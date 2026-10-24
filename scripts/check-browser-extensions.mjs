/** Actual Chromium and Firefox extensions -> installed host -> running Azrem. */
import {chromium} from "@playwright/test";
import fs from "node:fs/promises";
import path from "node:path";
import {spawn} from "node:child_process";
import assert from "node:assert/strict";
import {Marionette} from "./marionette-client.mjs";
const fixture=JSON.parse(await fs.readFile(process.argv[2],"utf8"));
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function until(fn,description){const deadline=Date.now()+45000;while(Date.now()<deadline){const result=await fn();if(result)return result;await wait(100);}throw new Error(`Extension acceptance timed out: ${description}`);}
const environment={...process.env,HOME:fixture.home,XDG_CONFIG_HOME:path.join(fixture.home,".config")};
let approvalSequence=0;
async function approveNative(approve=true,password=false){const id=++approvalSequence;const pending=path.join(fixture.root,"native-approval.json"),staged=pending+".tmp";await fs.writeFile(staged,JSON.stringify({id,approve,password}));await fs.rename(staged,pending);await until(async()=>{try{await fs.access(path.join(fixture.root,`native-approval-${id}.done`));return true;}catch{return false;}},"native desktop approval");}

const context=await chromium.launchPersistentContext(fixture.chrome_profile,{channel:"chromium",headless:true,env:environment,ignoreDefaultArgs:["--disable-extensions"],args:["--enable-unsafe-extension-debugging",`--disable-extensions-except=${fixture.chrome_extension}`,`--load-extension=${fixture.chrome_extension}`]});
try{
  const page=await context.newPage();await page.goto(`chrome-extension://${fixture.chrome_id}/panel.html`);
  await until(()=>page.locator("#identity").isEnabled(),"Chromium catalog");
  assert.equal(await page.locator("#extension-id").inputValue(),fixture.chrome_id);
  assert.equal(await page.locator("#profile").inputValue(),"default");
  assert((await page.locator("#keys").innerText()).includes(fixture.fingerprint));
  await page.locator("#identity").selectOption(fixture.fingerprint);await page.locator(`#keys input[value="${fixture.fingerprint}"]`).check();
  assert.equal(await page.locator("#identity-fingerprint").innerText(),fixture.fingerprint);
  assert.equal(await page.locator(`#keys input[value="${fixture.fingerprint}"]`).isChecked(),true);
  await page.locator("#engine").selectOption("rpgp");await until(async()=>await page.locator("#engine").isEnabled()&&await page.locator("#engine").inputValue()==="rpgp","Chromium engine switch");assert.equal(await page.locator("#identity").inputValue(),"");assert.equal(await page.locator("#keys input").count(),0);
  await page.locator("#engine").selectOption("gnupg");await until(()=>page.locator(`#keys input[value="${fixture.fingerprint}"]`).count(),"Chromium restored catalog");
  console.log(JSON.stringify({browser:"chromium",loaded_extension:true,native_messaging:true,profile:true,identity:true,recipient:true,engine_isolation:true}));
  await page.close();
  const web=await context.newPage();await web.goto(fixture.site_url);await web.locator("#field").focus();
  const cdp=await context.newCDPSession(web);const info=await cdp.send("Target.getTargetInfo");
  const popupPromise=context.waitForEvent("page");popupPromise.catch(()=>{});const browserCDP=await context.browser().newBrowserCDPSession();const targets=await browserCDP.send("Target.getTargets",{filter:[{type:"tab"}]});const tabTarget=targets.targetInfos.find(t=>t.url===fixture.site_url);assert(tabTarget,JSON.stringify(targets));await browserCDP.send("Extensions.triggerAction",{id:fixture.chrome_id,targetId:tabTarget.targetId});const panel=await popupPromise;
  await panel.waitForLoadState();await until(()=>panel.locator("#identity").isEnabled(),"Chromium action catalog");
  await panel.locator("#language").selectOption("fr");
  await panel.locator("#capture-field").click();await until(async()=>await panel.locator("#action-input").inputValue()==="Azrem browser action fixture","Chromium activeTab capture");
  await panel.locator(`#keys input[value="${fixture.fingerprint}"]`).check();await panel.locator("#identity").selectOption(fixture.fingerprint);
  async function chromiumRequest(action,{password=false,reject=false}={}){
    await panel.locator("#text-operation").selectOption(action);await panel.locator("#send-consent").check();await panel.locator("#submit-text").click();await until(async()=>(await panel.locator("#action-status").innerText()).includes("actualisez"),"Chromium waiting for desktop");
    assert.equal(await panel.locator("#action-output").inputValue(),"");await approveNative(!reject,password);
    await until(()=>panel.locator("#submit-text").isEnabled(),"Chromium completion");
    return panel.locator("#action-output").inputValue();
  }
  const encrypted=await chromiumRequest("encrypt_sign",{password:true});assert(encrypted.includes("BEGIN PGP MESSAGE"));
  assert.equal(await web.locator("#field").inputValue(),"Azrem browser action fixture");
  await panel.locator("#apply-field").click();assert.equal(await web.locator("#field").inputValue(),"Azrem browser action fixture");
  await panel.locator("#apply-consent").check();await panel.locator("#apply-field").click();await until(async()=>(await web.locator("#field").inputValue()).includes("BEGIN PGP MESSAGE"),"Chromium explicit insertion");
  await panel.locator("#capture-field").click();await until(async()=>(await panel.locator("#action-input").inputValue()).includes("BEGIN PGP MESSAGE"),"Chromium ciphertext capture");
  assert.equal(await chromiumRequest("decrypt",{password:true}),"Azrem browser action fixture");assert((await panel.locator("#verification-status").innerText()).includes(fixture.fingerprint));
  await web.locator("#field").fill("user edit after capture");await panel.locator("#apply-consent").check();await panel.locator("#apply-field").click();await until(async()=>(await panel.locator("#action-status").innerText()).includes("changé"),"Chromium stale field refusal");assert.equal(await web.locator("#field").inputValue(),"user edit after capture");
  await web.locator("#field").focus();await panel.locator("#capture-field").click();await until(async()=>await panel.locator("#action-input").inputValue()==="user edit after capture","Chromium recapture");
  assert.equal(await chromiumRequest("sign",{reject:true}),"");assert.equal(await web.evaluate(()=>!!window.submitted),false);
  console.log(JSON.stringify({browser:"chromium",actual_active_tab_action:true,field_capture:true,native_desktop_approval:true,encrypt_sign_decrypt:true,verified_fingerprint:true,explicit_insert:true,stale_target_refused:true,private_rejection:true,no_form_submission:true}));
}finally{await context.close();}

const firefoxLog=await fs.open(path.join(fixture.root,"firefox.log"),"w");
const firefox=spawn("/usr/bin/firefox",["--headless","--no-remote","--profile",fixture.firefox_profile,"--marionette","--remote-allow-system-access","about:blank"],{env:environment,stdio:["ignore",firefoxLog.fd,firefoxLog.fd]});
let driver;
try{
  await until(async()=>{if(firefox.exitCode!==null)throw new Error(`Firefox exited ${firefox.exitCode}: ${await fs.readFile(path.join(fixture.root,"firefox.log"),"utf8")}`);try{const c=new Marionette(fixture.firefox_port);await c.ready;driver=c;return true;}catch{return false;}},"Firefox Marionette");
  await driver.command("WebDriver:NewSession",{capabilities:{alwaysMatch:{browserName:"firefox",acceptInsecureCerts:true}}});
  await driver.command("Addon:Install",{path:fixture.firefox_extension,temporary:true});
  await driver.command("WebDriver:Navigate",{url:`moz-extension://${fixture.firefox_uuid}/panel.html`});
  await until(()=>driver.execute('return !!document.getElementById("identity") && !document.getElementById("identity").disabled'),"Firefox catalog");
  assert.equal(await driver.execute('return document.getElementById("extension-id").value'),fixture.firefox_id);
  assert((await driver.execute('return document.getElementById("keys").textContent')).includes(fixture.fingerprint));
  await driver.execute('const identity=document.getElementById("identity");identity.value=arguments[0];identity.dispatchEvent(new Event("change",{bubbles:true}));const box=[...document.querySelectorAll("#keys input")].find(b=>b.value===arguments[0]);box.checked=true;box.dispatchEvent(new Event("change",{bubbles:true}));',[fixture.fingerprint]);
  assert.equal(await driver.execute('return document.getElementById("identity-fingerprint").textContent'),fixture.fingerprint);
  assert.equal(await driver.execute('return [...document.querySelectorAll("#keys input")].some(b=>b.checked&&b.value===arguments[0])',[fixture.fingerprint]),true);
  await driver.execute('const e=document.getElementById("engine");e.value="rpgp";e.dispatchEvent(new Event("change",{bubbles:true}));');
  await until(()=>driver.execute('return document.getElementById("engine").value==="rpgp"&&!document.getElementById("engine").disabled'),"Firefox engine switch");assert.equal(await driver.execute('return document.getElementById("identity").value'),"");assert.equal(await driver.execute('return document.querySelectorAll("#keys input").length'),0);
  console.log(JSON.stringify({browser:"firefox",loaded_extension:true,native_messaging:true,profile:true,identity:true,recipient:true,engine_isolation:true}));
  await driver.command("WebDriver:Navigate",{url:fixture.site_url});
  await driver.execute('document.getElementById("field").focus();');
  const currentHandle=await driver.command("WebDriver:GetWindowHandle"),siteHandle=currentHandle.value??currentHandle;
  await driver.command("Marionette:SetContext",{value:"chrome"});
  await driver.execute('const {ExtensionParent}=ChromeUtils.importESModule("resource://gre/modules/ExtensionParent.sys.mjs");const extension=WebExtensionPolicy.getByID(arguments[0]).extension;ExtensionParent.apiManager.global.browserActionFor(extension).triggerAction(window);',[fixture.firefox_id]);
  await driver.command("Marionette:SetContext",{value:"content"});
  const handles=await until(async()=>{const h=await driver.command("WebDriver:GetWindowHandles");return h.length>1?h:null;},"Firefox action window");
  await driver.command("WebDriver:SwitchToWindow",{handle:handles.find(h=>h!==siteHandle)});
  const ffClick=async id=>until(()=>driver.execute('const node=document.getElementById(arguments[0]);if(!node||node.disabled)return false;node.click();return true;',[id]),`Firefox enabled ${id}`);
  await until(()=>driver.execute('return !!document.getElementById("identity")&&!document.getElementById("identity").disabled'),"Firefox action catalog").catch(async error=>{throw new Error(`${error.message}: ${JSON.stringify(await driver.execute('return {url:location.href,visibility:document.visibilityState,error:document.getElementById("error")?.textContent,body:document.body.textContent.slice(0,200)}'))}`);});
  await driver.execute('const l=document.getElementById("language");l.value="fr";l.dispatchEvent(new Event("change"));');await ffClick("capture-field");
  await until(()=>driver.execute('return document.getElementById("action-input").value==="Azrem browser action fixture"'),"Firefox activeTab capture");
  await driver.execute('const i=document.getElementById("identity");i.value=arguments[0];i.dispatchEvent(new Event("change"));const box=[...document.querySelectorAll("#keys input")].find(b=>b.value===arguments[0]);box.checked=true;box.dispatchEvent(new Event("change"));const action=document.getElementById("text-operation");action.value="encrypt_sign";action.dispatchEvent(new Event("input"));document.getElementById("send-consent").checked=true;',[fixture.fingerprint]);await ffClick("submit-text");
  await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("actualisez")'),"Firefox waiting for desktop").catch(async error=>{throw new Error(`${error.message}: ${JSON.stringify(await driver.execute('return {status:document.getElementById("action-status").textContent,engine:document.getElementById("engine").value,identity:document.getElementById("identity").value,error:document.getElementById("error").textContent,disabled:document.getElementById("submit-text").disabled}'))}`);});await approveNative(true,true);
  await until(()=>driver.execute('return document.getElementById("action-output").value.includes("BEGIN PGP MESSAGE")'),"Firefox encryption result");
  await driver.execute('document.getElementById("apply-consent").checked=true;');await ffClick("apply-field");
  await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("remplacé")'),"Firefox explicit insertion");
  await ffClick("capture-field");await until(()=>driver.execute('return document.getElementById("action-input").value.includes("BEGIN PGP MESSAGE")'),"Firefox ciphertext capture");
  await driver.execute('const action=document.getElementById("text-operation");action.value="decrypt";action.dispatchEvent(new Event("input"));document.getElementById("send-consent").checked=true;');await ffClick("submit-text");
  await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("actualisez")'),"Firefox waiting to decrypt");await approveNative(true,true);
  await until(()=>driver.execute('return document.getElementById("action-output").value==="Azrem browser action fixture"'),"Firefox verified decryption");
  assert((await driver.execute('return document.getElementById("verification-status").textContent')).includes(fixture.fingerprint));
  await driver.execute('document.getElementById("apply-consent").checked=true;');await ffClick("apply-field");await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("remplacé")'),"Firefox plaintext insertion");
  await driver.command("WebDriver:SwitchToWindow",{handle:siteHandle});assert.equal(await driver.execute('return document.getElementById("field").value'),"Azrem browser action fixture");assert.equal(await driver.execute('return !!window.submitted'),false);
  console.log(JSON.stringify({browser:"firefox",actual_active_tab_action:true,field_capture:true,native_desktop_approval:true,encrypt_sign_decrypt:true,verified_fingerprint:true,explicit_insert:true,no_form_submission:true}));
  await driver.command("WebDriver:DeleteSession");driver.close();driver=null;
}finally{
  driver?.close();if(firefox.exitCode===null){firefox.kill("SIGTERM");await wait(500);if(firefox.exitCode===null)firefox.kill("SIGKILL");}await firefoxLog.close();
}
