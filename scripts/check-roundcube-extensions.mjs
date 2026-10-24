/** Unmodified Roundcube application/editor + actual extensions + native approvals. */
import {chromium} from "@playwright/test";
import fs from "node:fs/promises";
import path from "node:path";
import {spawn} from "node:child_process";
import assert from "node:assert/strict";
import {Marionette} from "./marionette-client.mjs";
const fixture=JSON.parse(await fs.readFile(process.argv[2],"utf8")),mail=fixture.roundcube;
const wait=ms=>new Promise(r=>setTimeout(r,ms));
async function until(fn,description){const deadline=Date.now()+45000;while(Date.now()<deadline){if(await fn())return;await wait(100);}throw new Error(`Roundcube acceptance timed out: ${description}`);}
const environment={...process.env,HOME:fixture.home,XDG_CONFIG_HOME:path.join(fixture.home,".config")};
const text="Azrem Roundcube réel · é ⵣ\nDeuxième ligne, sans HTML.\nDernière ligne.";
const armor=value=>value.replace(/\r\n/g,"\n").replace(/\n+$/,"");
const cases=[];let sequence=0;
async function approve(){const id=++sequence,filename=path.join(fixture.root,"native-approval.json");await fs.writeFile(filename+".tmp",JSON.stringify({id,approve:true,password:true}));await fs.rename(filename+".tmp",filename);await until(async()=>{try{await fs.access(path.join(fixture.root,`native-approval-${id}.done`));return true;}catch{return false;}},"native approval");}

const context=await chromium.launchPersistentContext(fixture.chrome_profile,{channel:"chromium",headless:true,env:environment,viewport:{width:1280,height:900},ignoreDefaultArgs:["--disable-extensions"],args:["--enable-unsafe-extension-debugging",`--disable-extensions-except=${fixture.chrome_extension}`,`--load-extension=${fixture.chrome_extension}`]});
try{
  const web=await context.newPage();web.on("dialog",dialog=>dialog.dismiss());
  await web.goto(mail.url);await web.locator("#rcmloginuser").fill(mail.username);await web.locator("#rcmloginpwd").fill(mail.password);await web.locator("#rcmloginsubmit").click();
  await until(()=>web.evaluate(()=>window.rcmail?.commands.compose&&!window.rcmail.busy),"Chromium initialized compose command");await web.locator("a.compose").first().click();await web.locator('textarea[name="_message"]').waitFor({state:"visible"}).catch(async error=>{throw new Error(`${error.message}: ${JSON.stringify({url:web.url(),body:await web.locator("body").innerText(),frames:web.frames().map(f=>f.url()),pages:context.pages().map(p=>p.url())})}`);});
  const subject="Azrem Roundcube Chromium";
  await web.locator('input[name="_subject"]').fill(subject);
  const recipient=web.locator(".recipient-input input").first();await recipient.fill("recipient@example.invalid");await recipient.press("Enter");
  const body=web.locator('textarea[name="_message"]');await body.fill(text);await body.focus();
  assert.equal(await web.locator('input[name="_is_html"]').inputValue(),"0");
  const headers=await web.evaluate(()=>({subject:document.querySelector('[name="_subject"]').value,to:document.querySelector('[name="_to"]').value}));
  const composeURL=web.url();
  const popup=context.waitForEvent("page");popup.catch(()=>{});const cdp=await context.browser().newBrowserCDPSession();const targets=await cdp.send("Target.getTargets",{filter:[{type:"tab"}]});const target=targets.targetInfos.find(t=>t.url===composeURL);assert(target);await cdp.send("Extensions.triggerAction",{id:fixture.chrome_id,targetId:target.targetId});const panel=await popup;
  await panel.waitForLoadState();await until(()=>panel.locator("#identity").isEnabled(),"Chromium catalog");await panel.locator("#language").selectOption("fr");await panel.locator("#capture-field").click();await until(async()=>await panel.locator("#action-input").inputValue()===text,"Chromium actual composer capture");
  await panel.locator("#identity").selectOption(fixture.fingerprint);await panel.locator(`#keys input[value="${fixture.fingerprint}"]`).check();
  async function operation(action){await panel.locator("#text-operation").selectOption(action);await panel.locator("#send-consent").check();await panel.locator("#submit-text").click();await until(async()=>(await panel.locator("#action-status").innerText()).includes("actualisez"),"Chromium waiting");assert.equal(await panel.locator("#action-output").inputValue(),"");await approve();await until(()=>panel.locator("#submit-text").isEnabled(),"Chromium result");return panel.locator("#action-output").inputValue();}
  const ciphertext=await operation("encrypt_sign");assert(ciphertext.includes("BEGIN PGP MESSAGE"),JSON.stringify({status:await panel.locator("#action-status").innerText(),error:await panel.locator("#error").innerText(),engine:await panel.locator("#engine").inputValue()}));assert.equal(await body.inputValue(),text);
  await panel.locator("#apply-field").click();assert.equal(await body.inputValue(),text);await panel.locator("#apply-consent").check();await panel.locator("#apply-field").click();await until(async()=>await body.inputValue()===ciphertext,"Chromium composer insertion");
  assert.deepEqual(await web.evaluate(()=>({subject:document.querySelector('[name="_subject"]').value,to:document.querySelector('[name="_to"]').value})),headers);
  // Use the real webmail Save command and then reopen the stored draft.
  await web.locator("a.save").first().click();await until(()=>web.evaluate(()=>!!window.rcmail?.env.draft_id),"Chromium Roundcube IMAP save");
  const uid=await web.evaluate(()=>String(window.rcmail.env.draft_id));await panel.close();
  await web.goto(`${mail.url}?_task=mail&_action=compose&_draft_uid=${encodeURIComponent(uid)}&_mbox=Drafts`);
  await until(async()=>armor(await body.inputValue())===armor(ciphertext),"Chromium reopened draft exact text").catch(async error=>{throw new Error(`${error.message}: ${JSON.stringify({url:web.url(),uid,body:await body.inputValue(),expected:ciphertext})}`);});const storedCipher=await body.inputValue();await body.focus();
  const nextPopup=context.waitForEvent("page");nextPopup.catch(()=>{});const nextTargets=await cdp.send("Target.getTargets",{filter:[{type:"tab"}]});await cdp.send("Extensions.triggerAction",{id:fixture.chrome_id,targetId:nextTargets.targetInfos.find(t=>t.url===web.url()).targetId});const next=await nextPopup;
  await next.waitForLoadState();await until(()=>next.locator("#identity").isEnabled(),"Chromium reopened catalog");await next.locator("#capture-field").click();await until(async()=>await next.locator("#action-input").inputValue()===storedCipher,"Chromium saved draft capture");
  await next.locator("#text-operation").selectOption("decrypt");await next.locator("#expected-signer").fill(fixture.fingerprint);await next.locator("#send-consent").check();await next.locator("#submit-text").click();await until(async()=>(await next.locator("#action-status").innerText()).includes("actualisez"),"Chromium decrypt waiting");await approve();await until(async()=>await next.locator("#action-output").inputValue()===text,"Chromium draft verified plaintext");assert((await next.locator("#verification-status").innerText()).includes(fixture.fingerprint));
  await next.locator("#apply-consent").check();await next.locator("#apply-field").click();await until(async()=>await body.inputValue()===text,"Chromium plaintext insertion");
  // Capture the real editor again, prepare a result, then emulate a user edit.
  await next.locator("#capture-field").click();await until(async()=>await next.locator("#action-input").inputValue()===text,"Chromium recapture");await next.locator(`#keys input[value="${fixture.fingerprint}"]`).check();await next.locator("#text-operation").selectOption("encrypt");await next.locator("#send-consent").check();await next.locator("#submit-text").click();await until(async()=>(await next.locator("#action-status").innerText()).includes("actualisez"),"Chromium stale request waiting");await approve();await until(()=>next.locator("#submit-text").isEnabled(),"Chromium stale result");
  await body.fill("Unsent user edit");await next.locator("#apply-consent").check();await next.locator("#apply-field").click();await until(async()=>(await next.locator("#action-status").innerText()).includes("changé"),"Chromium stale real editor refusal");assert.equal(await body.inputValue(),"Unsent user edit");
  cases.push({browser:"chromium",browser_version:context.browser().version(),subject,ciphertext,armor_terminal_newline_normalized:storedCipher!==ciphertext,plain_composer:true,native_approval:true,headers_unchanged:true,draft_reopened:true,verified_roundtrip:true,explicit_insert:true,stale_edit_refused:true});console.log(JSON.stringify({...cases.at(-1),ciphertext:undefined}));
}finally{await context.close();}

const firefoxLog=await fs.open(path.join(fixture.root,"firefox-roundcube.log"),"w");
const firefox=spawn("/usr/bin/firefox",["--headless","--no-remote","--profile",fixture.firefox_profile,"--marionette","--remote-allow-system-access","about:blank"],{env:environment,stdio:["ignore",firefoxLog.fd,firefoxLog.fd]});
let driver;
try{
  await until(async()=>{if(firefox.exitCode!==null)throw new Error(await fs.readFile(path.join(fixture.root,"firefox-roundcube.log"),"utf8"));try{const c=new Marionette(fixture.firefox_port);await c.ready;driver=c;return true;}catch{return false;}},"Firefox Marionette");
  const session=await driver.command("WebDriver:NewSession",{capabilities:{alwaysMatch:{browserName:"firefox"}}});
  await driver.command("Addon:Install",{path:fixture.firefox_extension,temporary:true});
  await driver.command("WebDriver:Navigate",{url:mail.url});
  await driver.execute('document.getElementById("rcmloginuser").value=arguments[0];document.getElementById("rcmloginpwd").value=arguments[1];document.getElementById("rcmloginsubmit").click();',[mail.username,mail.password]);
  await until(()=>driver.execute('const button=document.querySelector("a.compose"),app=window.wrappedJSObject?.rcmail??window.rcmail;if(!button||!app?.commands.compose||app.busy)return false;button.click();return true;'),"Firefox compose link").catch(async error=>{throw new Error(`${error.message}: ${JSON.stringify(await driver.execute('return {url:location.href,body:document.body.textContent.slice(0,1000),app:!!window.rcmail,unwrapped:!!window.wrappedJSObject?.rcmail}'))}`);});
  await until(()=>driver.execute('return !!document.querySelector(\'textarea[name="_message"]\')'),"Firefox actual composer");
  const subject="Azrem Roundcube Firefox";
  await driver.execute('const subject=document.querySelector(\'[name="_subject"]\');subject.value=arguments[0];subject.dispatchEvent(new Event("input",{bubbles:true}));const recipient=document.querySelector(".recipient-input input");recipient.value="recipient@example.invalid";recipient.dispatchEvent(new Event("input",{bubbles:true}));recipient.dispatchEvent(new KeyboardEvent("keydown",{key:"Enter",keyCode:13,which:13,bubbles:true}));recipient.dispatchEvent(new Event("blur"));const body=document.querySelector(\'textarea[name="_message"]\');body.value=arguments[1];body.dispatchEvent(new Event("input",{bubbles:true}));body.focus();',[subject,text]);
  assert.equal(await driver.execute('return document.querySelector(\'[name="_is_html"]\').value'),"0");
  const headers=await driver.execute('return {subject:document.querySelector(\'[name="_subject"]\').value,to:document.querySelector(\'[name="_to"]\').value}');assert(headers.to.includes("recipient@example.invalid"));
  const h=await driver.command("WebDriver:GetWindowHandle"),site=h.value??h;
  async function actionWindow(){
    await driver.command("Marionette:SetContext",{value:"chrome"});await driver.execute('const {ExtensionParent}=ChromeUtils.importESModule("resource://gre/modules/ExtensionParent.sys.mjs");ExtensionParent.apiManager.global.browserActionFor(WebExtensionPolicy.getByID(arguments[0]).extension).triggerAction(window);',[fixture.firefox_id]);await driver.command("Marionette:SetContext",{value:"content"});
    let chosen;await until(async()=>{const handles=await driver.command("WebDriver:GetWindowHandles");chosen=handles.find(item=>item!==site);return !!chosen;},"Firefox extension window");await driver.command("WebDriver:SwitchToWindow",{handle:chosen});await until(()=>driver.execute('return !!document.getElementById("identity")&&!document.getElementById("identity").disabled'),"Firefox catalog");await driver.execute('const l=document.getElementById("language");l.value="fr";l.dispatchEvent(new Event("change"));');return chosen;
  }
  const click=async id=>until(()=>driver.execute('const e=document.getElementById(arguments[0]);if(!e||e.disabled)return false;e.click();return true;',[id]),`Firefox ${id}`);
  await actionWindow();await click("capture-field");await until(()=>driver.execute('return document.getElementById("action-input").value===arguments[0]',[text]),"Firefox real body capture");
  await driver.execute('const id=arguments[0],identity=document.getElementById("identity");identity.value=id;identity.dispatchEvent(new Event("change"));const box=[...document.querySelectorAll("#keys input")].find(e=>e.value===id);box.checked=true;box.dispatchEvent(new Event("change"));',[fixture.fingerprint]);
  async function operation(action,expected=""){
    await driver.execute('const e=document.getElementById("text-operation");e.value=arguments[0];e.dispatchEvent(new Event("input"));document.getElementById("expected-signer").value=arguments[1];document.getElementById("send-consent").checked=true;',[action,expected]);await click("submit-text");await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("actualisez")'),"Firefox native waiting");assert.equal(await driver.execute('return document.getElementById("action-output").value'),"");await approve();await until(()=>driver.execute('return !document.getElementById("submit-text").disabled'),"Firefox result");return driver.execute('return document.getElementById("action-output").value');
  }
  const ciphertext=await operation("encrypt_sign");assert(ciphertext.includes("BEGIN PGP MESSAGE"));
  await driver.execute('document.getElementById("apply-consent").checked=true;');await click("apply-field");await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("remplacé")'),"Firefox ciphertext inserted");
  await driver.command("WebDriver:CloseWindow");await driver.command("WebDriver:SwitchToWindow",{handle:site});
  assert.equal(await driver.execute('return document.querySelector(\'textarea[name="_message"]\').value'),ciphertext);assert.deepEqual(await driver.execute('return {subject:document.querySelector(\'[name="_subject"]\').value,to:document.querySelector(\'[name="_to"]\').value}'),headers);
  await driver.execute('document.querySelector("a.save").click();');await until(()=>driver.execute('return !!(window.wrappedJSObject?.rcmail??window.rcmail)?.env.draft_id'),"Firefox IMAP save");
  const uid=await driver.execute('return String((window.wrappedJSObject?.rcmail??window.rcmail).env.draft_id)');await driver.command("WebDriver:Navigate",{url:`${mail.url}?_task=mail&_action=compose&_draft_uid=${encodeURIComponent(uid)}&_mbox=Drafts`});await until(async()=>{const value=await driver.execute('return document.querySelector(\'textarea[name="_message"]\')?.value');return typeof value==="string"&&armor(value)===armor(ciphertext);},"Firefox reopened exact draft");
  const storedCipher=await driver.execute('const body=document.querySelector(\'textarea[name="_message"]\');body.focus();return body.value;');await actionWindow();await click("capture-field");await until(()=>driver.execute('return document.getElementById("action-input").value===arguments[0]',[storedCipher]),"Firefox saved draft capture");assert.equal(await operation("decrypt",fixture.fingerprint),text);assert((await driver.execute('return document.getElementById("verification-status").textContent')).includes(fixture.fingerprint));
  await driver.execute('document.getElementById("apply-consent").checked=true;');await click("apply-field");await until(()=>driver.execute('return document.getElementById("action-status").textContent.includes("remplacé")'),"Firefox plaintext inserted");
  await driver.command("WebDriver:CloseWindow");await driver.command("WebDriver:SwitchToWindow",{handle:site});assert.equal(await driver.execute('return document.querySelector(\'textarea[name="_message"]\').value'),text);
  cases.push({browser:"firefox",browser_version:session.capabilities?.browserVersion??session.value?.capabilities?.browserVersion??await driver.execute('return navigator.userAgent'),subject,ciphertext,armor_terminal_newline_normalized:storedCipher!==ciphertext,plain_composer:true,native_approval:true,headers_unchanged:true,draft_reopened:true,verified_roundtrip:true,explicit_insert:true});console.log(JSON.stringify({...cases.at(-1),ciphertext:undefined}));
  await driver.command("WebDriver:DeleteSession");driver.close();driver=null;
}finally{driver?.close();if(firefox.exitCode===null){firefox.kill("SIGTERM");await wait(500);if(firefox.exitCode===null)firefox.kill("SIGKILL");}await firefoxLog.close();}
await fs.writeFile(path.join(fixture.root,"roundcube-results.json"),JSON.stringify({editor:"Roundcube",version:mail.version,mode:"plain text",expected_signer:fixture.fingerprint,cases}));
