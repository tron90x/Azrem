import {pageField} from "./page-field.mjs";
import {validText,MAX_TEXT} from "./protocol.mjs";
import {textMessages} from "./text-i18n.mjs";
import {errorText} from "./i18n.mjs";
const $=id=>document.getElementById(id),wait=ms=>new Promise(r=>setTimeout(r,ms));
export function installTextActions({api,rpc,context,run,language}){
  const source=new URL(location.href).searchParams.get("tab");const tabId=source&&/^\d+$/.test(source)?Number(source):null;
  let captured=null,result=null,job=null,active=false,cancelled=false,supported=false;
  const m=()=>textMessages(language());
  const status=code=>{$("action-status").textContent=m()[code]??errorText(language(),code);};
  const emptyResult=()=>{result=null;$("action-output").value="";$("apply-consent").checked=false;$("verification-status").textContent="";$("apply-field").disabled=true;};
  let selectionContext="";
  function sync(){const c=context(),current=JSON.stringify([c.profile,c.engine,c.identity,c.recipients]);if(current!==selectionContext){selectionContext=current;emptyResult();$("send-consent").checked=false;}const blocked=active||c.busy;$("capture-field").disabled=blocked||tabId===null;$("submit-text").disabled=blocked||!c.ready||!captured||!supported;$("cancel-text").hidden=!active;$("apply-field").disabled=blocked||!result||!captured;for(const id of ["text-operation","action-input","action-signature","expected-signer","require-pq","send-consent"])$(id).disabled=blocked;$("require-pq").disabled=blocked||c.engine!=="rpgp";}
  function translate(){document.querySelectorAll("[data-text-i18n]").forEach(node=>{node.textContent=m()[node.dataset.textI18n]??"";});sync();}
  async function execute(action,token="",replacement=""){
    if(tabId===null)throw new Error("noTarget");
    let replies;try{replies=await api.scripting.executeScript({target:{tabId,frameIds:[0]},world:"ISOLATED",func:pageField,args:[action,token,replacement]});}catch{throw new Error("field_changed");}
    const value=replies?.length===1&&replies[0].result;if(!value?.ok)throw new Error(value?.code??"field_changed");return value;
  }
  async function capture(){if(active)return;await run(async()=>{
    emptyResult();captured=null;$("action-input").value="";$("action-signature").value="";$("send-consent").checked=false;
    const value=await execute("capture");if(typeof value.text!=="string"||new TextEncoder().encode(value.text).length>MAX_TEXT||typeof value.token!=="string"||typeof value.origin!=="string")throw new Error("unsupported_field");
    captured=value;$("action-input").value=value.text;$("field-origin").textContent=value.origin;$("action-status").textContent="";
  }).catch(error=>status(error.message));sync();}
  async function submit(){
    if(active||!captured||!$("send-consent").checked||!supported)return;
    const c=context(),action=$("text-operation").value;
    const request={profile_id:c.profile,engine:c.engine,action,origin:captured.origin,text:$("action-input").value,signature:action==="verify"?$("action-signature").value:"",recipients:["encrypt","encrypt_sign"].includes(action)?c.recipients:[],identity:["sign","encrypt_sign"].includes(action)||action==="decrypt"&&c.engine==="rpgp"?c.identity:"",expected:["verify","decrypt"].includes(action)?$("expected-signer").value.trim().toUpperCase():"",require_pq:c.engine==="rpgp"&&$("require-pq").checked};
    if(!validText(request)){status("invalid_request");return;}
    emptyResult();active=true;cancelled=false;sync();
    try{await run(async()=>{
      const started=await rpc({op:"propose_text",request});job=started.ticket;status("waiting");const deadline=Date.now()+180000;
      while(job){
        if(cancelled||Date.now()>deadline){try{await rpc({op:"cancel_text",ticket:job});}catch{}throw new Error(cancelled?"request_rejected":"request_expired");}
        await wait(1000);let reply;try{reply=await rpc({op:"text_result",ticket:job});}catch(error){if(error.message==="busy")continue;throw error;}
        if(reply.error)throw new Error(reply.error);
        if(reply.state==="done"){
          if(cancelled)throw new Error("request_rejected");
          if(action==="sign"?(typeof reply.signature!=="string"||reply.text!==null):(typeof reply.text!=="string"||reply.signature!==null)||action==="verify"&&reply.verified!==true||action==="decrypt"&&request.expected&&reply.verified!==true)throw new Error("invalid_response");
          result=reply.signature??reply.text;$("action-output").value=result??"";$("verification-status").textContent=reply.verified===true?`${m().verified}\n${reply.signers.join("\n")}`:m().unsigned;$("action-status").textContent="";break;
        }
        if(!["awaiting_approval","running"].includes(reply.state))throw new Error("request_rejected");
      }
    });}catch(error){emptyResult();status(error.message);}finally{job=null;active=false;$("send-consent").checked=false;sync();}
  }
  $("capture-field").addEventListener("click",()=>{void capture();});
  $("submit-text").addEventListener("click",()=>{void submit();});
  $("cancel-text").addEventListener("click",()=>{cancelled=true;});
  $("apply-field").addEventListener("click",()=>{if(!result||!captured||!$("apply-consent").checked)return;void run(async()=>{await execute("apply",captured.token,result);captured=null;emptyResult();status("applied");}).catch(error=>status(error.message)).finally(sync);});
  for(const id of ["action-input","action-signature","expected-signer","text-operation","require-pq"])$(id).addEventListener("input",()=>{emptyResult();$("send-consent").checked=false;});
  if(tabId===null)status("noTarget");
  return {translate,sync,active:()=>active,capabilities:hello=>{supported=hello?.operations?.includes("propose_text")&&hello.private_operations===true;sync();},reset(){cancelled=true;captured=null;emptyResult();$("action-input").value="";$("action-signature").value="";$("field-origin").textContent="";$("send-consent").checked=false;void execute("release").catch(()=>{});sync();},close(){cancelled=true;if(job)void rpc({op:"cancel_text",ticket:job}).catch(()=>{});void execute("release").catch(()=>{});}};
}
