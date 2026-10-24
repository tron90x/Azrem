import {PANEL_PORT,MAX_KEYS,canReceive,canIdentify,selectionFor,engineId} from "./protocol.mjs";
import {messages,errorText,languages} from "./i18n.mjs";
import {installTextActions} from "./text-actions.mjs";
const api=globalThis.browser??globalThis.chrome;
const $=id=>document.getElementById(id);
let language="fr",client=null,sequence=0,busy=false,generation=0,timer=null,ready=false,errorCode="",profile="",engine="gnupg",profiles=[],keys=[],total=0,identity="",recipients=new Set(),wanted=null;
const textActions=installTextActions({api,rpc,context:()=>({ready,busy,profile,engine,identity,recipients:[...recipients]}),language:()=>language,async run(action){if(busy)throw new Error("busy");busy=true;sync();try{return await action();}finally{busy=false;sync();}}});
const storage=async(method,area,value)=>{try{return await api.storage[area][method](value);}catch{return {};}};
function openClient(){
  const port=api.runtime.connect({name:PANEL_PORT});let pending=null,closed=false;
  const reject=code=>{if(pending){clearTimeout(pending.timer);pending.reject(new Error(code));pending=null;}};
  port.onMessage.addListener(message=>{
    if(message.kind==="disconnected"){reject(message.code);if(!busy)invalidate(message.code);return;}
    if(!pending||message.id!==pending.id)return;
    const current=pending;pending=null;clearTimeout(current.timer);if(message.kind==="result")current.resolve(message.result);else current.reject(new Error(message.code||"invalid_response"));
  });
  port.onDisconnect.addListener(()=>{void api.runtime.lastError;closed=true;reject("native_disconnected");const current=client?.port===port;if(current)client=null;if(!busy&&current)invalidate("native_disconnected");});
  return {port,request(operation){if(closed)return Promise.reject(new Error("native_disconnected"));if(pending)return Promise.reject(new Error("busy"));return new Promise((resolve,reject)=>{const id=`u${++sequence}`;pending={id,resolve,reject,timer:setTimeout(()=>{pending=null;reject(new Error("request_timeout"));},14000)};try{port.postMessage({kind:"request",id,operation});}catch{pending=null;reject(new Error("native_unavailable"));}});},close(){closed=true;reject("native_disconnected");port.disconnect();}};
}
function rpc(operation){if(!client)client=openClient();return client.request(operation);}
function resetCatalog(){ready=false;profile="";profiles=[];keys=[];total=0;identity="";recipients.clear();wanted=null;$("profile").replaceChildren();$("identity").replaceChildren();$("keys").replaceChildren();$("identity-fingerprint").textContent="";$("catalog-count").textContent="";}
function invalidate(code,clearSelection=true){generation++;resetCatalog();textActions.reset();errorCode=code;if(clearSelection)void storage("remove","session","selection");sync();}
function option(value,label,disabled=false){const node=document.createElement("option");node.value=value;node.textContent=label;node.disabled=disabled;return node;}
function translate(){const m=messages(language);document.documentElement.lang=language;$("language").value=language;document.querySelectorAll("[data-i18n]").forEach(e=>{e.textContent=m[e.dataset.i18n]??"";});$("keys").setAttribute("aria-label",m.recipients);textActions.translate();renderProfiles();renderIdentity();renderKeys();sync();}
function renderProfiles(){const m=messages(language);$("profile").replaceChildren(...profiles.map(p=>option(p.id,p.name+(p.active?"":` · ${m.inactive}`),!p.active||!p.available)));$("profile").value=profile;}
function renderIdentity(){const m=messages(language);const entries=keys.filter(k=>k.has_private_key);$("identity").replaceChildren(option("",m.chooseIdentity),...entries.map(k=>option(k.fingerprint,`${k.label} · ${k.fingerprint}`,!canIdentify(k))));$("identity").value=identity;$("identity-fingerprint").textContent=identity;}
function renderKeys(){
  const m=messages(language),query=$("search").value.toLocaleLowerCase().trim(),compact=query.replace(/\s/g,"");
  const filtered=keys.filter(k=>!query||k.label.toLocaleLowerCase().includes(query)||k.fingerprint.toLowerCase().includes(compact));
  const nodes=filtered.map(k=>{
    const article=document.createElement("article");article.className=`key${canReceive(k)?"":" unusable"}`;
    const label=document.createElement("label"),box=document.createElement("input"),info=document.createElement("span"),name=document.createElement("strong"),fp=document.createElement("code"),state=document.createElement("p"),algorithms=document.createElement("p");
    box.type="checkbox";box.value=k.fingerprint;box.checked=recipients.has(k.fingerprint);box.disabled=busy||!canReceive(k)||recipients.size>=32&&!box.checked;
    name.textContent=k.label.replace(/[\u0000-\u001f\u007f]/g," ");fp.textContent=k.fingerprint;state.className="state";state.textContent=k.revoked?m.revoked:k.expired?m.expired:canReceive(k)?m.usable:m.unusable;algorithms.className="algorithms";algorithms.textContent=k.algorithms.join(" · ");
    info.append(name,fp,state,algorithms);label.append(box,info);article.append(label);
    box.addEventListener("change",()=>{if(box.checked&&canReceive(k)&&recipients.size<32)recipients.add(k.fingerprint);else recipients.delete(k.fingerprint);wanted=null;void saveSelection();sync();});return article;
  });
  $("keys").replaceChildren(...nodes);$("empty").hidden=filtered.length>0||!ready;$("empty").textContent=keys.length?m.noSearch:m.noKeys;
}
function sync(){
  textActions.sync();
  const m=messages(language);$("panel").setAttribute("aria-busy",String(busy));$("connection-status").textContent=busy?m.connecting:ready?m.ready:m.emptyContext;
  $("error").hidden=!errorCode;$("error").textContent=errorCode?errorText(language,errorCode):"";
  for(const id of ["profile","engine","search","identity","clear-selection"])$(id).disabled=busy||!ready;
  $("refresh").disabled=busy;$("engine").value=engine;$("identity-fingerprint").textContent=identity;
  $("catalog-count").textContent=ready?`${m.loaded}: ${keys.length}/${total}${keys.length>=MAX_KEYS&&keys.length<total?` · ${m.catalogLimit}`:""}`:"";
  $("selection-count").textContent=ready?`${m.selected}: ${recipients.size}${recipients.size>=32?` · ${m.selectionLimit}`:""}`:"";
  $("load-more").hidden=!ready||keys.length>=total||keys.length>=MAX_KEYS;$("load-more").disabled=busy;
  $("keys").querySelectorAll('input[type="checkbox"]').forEach(box=>{const key=keys.find(k=>k.fingerprint===box.value);box.disabled=busy||!key||!canReceive(key)||recipients.size>=32&&!recipients.has(box.value);box.checked=recipients.has(box.value);});
  if(errorCode)$("setup").open=true;
}
async function saveSelection(){if(!ready)return;await storage("set","session",{selection:{profile_id:profile,engine,identity,recipients:[...recipients]}});}
function restoreReferences(){const chosen=selectionFor(wanted,profile,engine,keys);identity=chosen.identity;recipients=new Set(chosen.recipients);}
function checkGeneration(epoch){if(epoch!==generation||document.visibilityState==="hidden")throw new Error("native_disconnected");}
async function pageKeys(offset,epoch){
  const operation={op:"list_keys",profile_id:profile,engine,offset,limit:Math.min(100,MAX_KEYS-offset)};
  const data=await rpc(operation);checkGeneration(epoch);if(data.type!=="keys"||data.profile_id!==profile||data.engine!==engine||data.offset!==offset)throw new Error("catalog_changed");
  if(offset&&data.total!==total||data.total<offset||data.keys.length===0&&offset<data.total)throw new Error("catalog_changed");
  const seen=new Set(keys.map(k=>k.fingerprint));for(const key of data.keys){const fp=key.fingerprint.toUpperCase();if(seen.has(fp))throw new Error("catalog_changed");seen.add(fp);keys.push({...key,fingerprint:fp});}total=data.total;
}
async function refresh(){
  if(busy)return;const epoch=++generation;busy=true;errorCode="";resetCatalog();textActions.reset();sync();
  try{
    const saved=await storage("get","session","selection");checkGeneration(epoch);wanted=saved.selection??null;if(engineId(wanted?.engine))engine=wanted.engine;
    const hello=await rpc({op:"hello"});textActions.capabilities(hello);checkGeneration(epoch);const status=await rpc({op:"status"});checkGeneration(epoch);if(!status.active_profile_id)throw new Error("profile_not_authorized");if(status.locked)throw new Error("vault_locked");if(!status.catalog_authorized)throw new Error("profile_not_authorized");
    const data=await rpc({op:"list_profiles"});checkGeneration(epoch);if(data.active_profile_id!==status.active_profile_id)throw new Error("catalog_changed");profile=data.active_profile_id;profiles=data.profiles;
    await pageKeys(0,epoch);ready=true;restoreReferences();renderProfiles();renderIdentity();renderKeys();
  }catch(error){if(epoch===generation)invalidate(error instanceof Error?error.message:"transport_error");}
   finally{busy=false;sync();}
}
async function loadMore(){if(busy||!ready||keys.length>=total||keys.length>=MAX_KEYS)return;const epoch=generation;busy=true;sync();try{if(!wanted)wanted={profile_id:profile,engine,identity,recipients:[...recipients]};await pageKeys(keys.length,epoch);restoreReferences();renderIdentity();renderKeys();}catch(error){if(epoch===generation)invalidate(error instanceof Error?error.message:"transport_error");}finally{busy=false;sync();}}
async function poll(){
  let acquired=false;
  try{if(ready&&!busy&&document.visibilityState!=="hidden"){acquired=true;busy=true;sync();const status=await rpc({op:"status"});if(status.locked||!status.catalog_authorized||status.active_profile_id!==profile)invalidate(!status.active_profile_id?"profile_not_authorized":status.locked?"vault_locked":"catalog_changed");}}
  catch(error){invalidate(error instanceof Error?error.message:"transport_error");}
  finally{if(acquired)busy=false;sync();timer=setTimeout(poll,5000);}
}
$("refresh").addEventListener("click",()=>{void refresh();});
$("engine").addEventListener("change",()=>{engine=$("engine").value;wanted=null;void storage("remove","session","selection").then(refresh);});
$("profile").addEventListener("change",()=>{if($("profile").value!==profile){$("profile").value=profile;invalidate("profile_not_active");}});
$("search").addEventListener("input",renderKeys);
$("identity").addEventListener("change",()=>{const key=keys.find(k=>k.fingerprint===$("identity").value);identity=key&&canIdentify(key)?key.fingerprint:"";wanted=null;void saveSelection();sync();});
$("clear-selection").addEventListener("click",()=>{identity="";recipients.clear();wanted=null;renderIdentity();renderKeys();void saveSelection();sync();});
$("load-more").addEventListener("click",()=>{void loadMore();});
$("language").addEventListener("change",()=>{language=languages.includes($("language").value)?$("language").value:"fr";void storage("set","local",{language});translate();});
document.addEventListener("visibilitychange",()=>{if(textActions.active())return;if(document.visibilityState==="hidden"){invalidate("native_disconnected",false);const previous=client;client=null;previous?.close();}else void refresh();});
window.addEventListener("pagehide",()=>{textActions.close();clearTimeout(timer);client?.close();client=null;resetCatalog();},{once:true});
async function start(){
  $("extension-id").value=api.runtime.id;const saved=await storage("get","local","language");language=languages.includes(saved.language)?saved.language:navigator.language.startsWith("en")?"en":navigator.language.startsWith("kab")?"kab":"fr";translate();await refresh();timer=setTimeout(poll,5000);
}
void start();
