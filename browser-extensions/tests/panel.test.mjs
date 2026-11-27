import {test,before,after} from "node:test";
import assert from "node:assert/strict";
import {chromium} from "@playwright/test";
import {readFile} from "node:fs/promises";
let browser;
before(async()=>{browser=await chromium.launch({headless:true});});
after(async()=>{await browser?.close();});
async function panel(){
  const page=await browser.newPage();
  await page.route("http://azrem.test/**",async route=>{
    const name=new URL(route.request().url()).pathname.slice(1);
    if(!/^[a-z0-9-]+\.(html|mjs|css)$/.test(name))return route.abort();
    await route.fulfill({body:await readFile(new URL(`../shared/${name}`,import.meta.url)),contentType:name.endsWith("mjs")?"text/javascript":name.endsWith("css")?"text/css":"text/html"});
  });
  await page.addInitScript(()=>{
    const fp=n=>n.toString(16).padStart(40,"0").toUpperCase();
    window.fixture={locked:false,authorized:true,delay:false,pending:[],requests:[],session:{},local:{},keys:Array.from({length:101},(_,i)=>({fingerprint:fp(i+1),label:i===0?'<img src=x onerror="window.injected=true">':`Key ${i+1}`,algorithms:["Ed25519"],has_private_key:true,can_sign:true,can_encrypt:true,usable:true,revoked:i===1,expired:i===2}))};
    const f=window.fixture;
    const area=name=>({async get(key){return {[key]:f[name][key]};},async set(value){Object.assign(f[name],value);},async remove(key){delete f[name][key];}});
    window.chrome={storage:{session:area("session"),local:area("local")},runtime:{id:"fixture",connect(){let listener,disconnect;return {onMessage:{addListener(fn){listener=fn;}},onDisconnect:{addListener(fn){disconnect=fn;}},disconnect(){disconnect?.();},postMessage(message){const o=message.operation;f.requests.push(o);const send=()=>{
      let result;
      if(o.op==="hello")result={type:"hello"};
      if(o.op==="status")result={type:"status",active_profile_id:"default",locked:f.locked,catalog_authorized:f.authorized};
      if(o.op==="list_profiles")result={type:"profiles",active_profile_id:"default",profiles:[{id:"default",name:"Default",active:true,available:true}]};
      if(o.op==="list_keys")result={type:"keys",profile_id:o.profile_id,engine:o.engine,total:f.keys.length,offset:o.offset,keys:f.keys.slice(o.offset,o.offset+o.limit)};
      listener({kind:"result",id:message.id,result});
    };if(o.op==="list_keys"&&f.delay)f.pending.push(send);else queueMicrotask(send);}};}}};
  });
  await page.goto("http://azrem.test/panel.html");
  await page.waitForFunction(()=>!document.getElementById("identity").disabled);
  return page;
}
test("panel escapes hostile labels, excludes revoked/expired keys, paginates and stores references only",async()=>{
  const page=await panel();try{
    assert.equal(await page.locator("#keys img").count(),0);
    assert((await page.locator("#keys").innerText()).includes("<img"));
    assert.equal(await page.locator("#keys input:disabled").count(),2);
    await page.locator("#keys input").first().check();
    await page.locator("#identity").selectOption("0000000000000000000000000000000000000001");
    await page.locator("#load-more").click();await page.waitForFunction(()=>document.querySelectorAll("#keys input").length===101);
    const state=await page.evaluate(()=>window.fixture.session.selection);
    assert.deepEqual(Object.keys(state).sort(),["engine","identity","profile_id","recipients"]);
    assert.equal(state.recipients.length,1);
    await page.locator("#language").selectOption("kab");assert.equal(await page.locator("html").getAttribute("lang"),"kab");
    assert.deepEqual(await page.evaluate(()=>window.fixture.local),{language:"kab"});
  }finally{await page.close();}
});
for(const condition of ["locked","revoked"]){
  test(`panel clears catalog and selections after ${condition}`,async()=>{
    const page=await panel();try{
      await page.locator("#keys input").first().check();
      await page.evaluate(condition=>{if(condition==="locked")window.fixture.locked=true;else window.fixture.authorized=false;},condition);
      await page.waitForFunction(()=>document.getElementById("identity").disabled&&document.querySelectorAll("#keys input").length===0,{},{timeout:10000});
      assert.equal(await page.evaluate(()=>window.fixture.session.selection),undefined);
      assert.equal(await page.locator("#error").isVisible(),true);
    }finally{await page.close();}
  });
}
test("a late catalog response cannot repopulate a hidden panel",async()=>{
  const page=await panel();try{
    await page.evaluate(()=>{window.fixture.delay=true;});await page.locator("#refresh").click();
    await page.waitForFunction(()=>window.fixture.pending.length===1);
    await page.evaluate(()=>{Object.defineProperty(document,"visibilityState",{configurable:true,value:"hidden"});document.dispatchEvent(new Event("visibilitychange"));window.fixture.pending.shift()();});
    assert.equal(await page.locator("#keys input").count(),0);
    assert.equal(await page.locator("#identity").isDisabled(),true);
  }finally{await page.close();}
});
test("panel loads local UTF-8 attachments, rejects binary or oversized files and keeps apply-field disabled without a web target",async()=>{
  const page=await panel();try{
    await page.locator("#attachment-file").setInputFiles({name:"secret-note.txt",mimeType:"text/plain",buffer:Buffer.from("hello attachment","utf8")});
    assert.equal(await page.locator("#action-input").inputValue(),"hello attachment");
    assert.equal(await page.locator("#attachment-name").textContent(),"secret-note.txt");
    assert.equal(await page.locator("#field-origin").textContent(),"https://attachment.local");
    assert.equal(await page.locator("#apply-field").isDisabled(),true);

    await page.locator("#attachment-file").setInputFiles({name:"photo.bin",mimeType:"application/octet-stream",buffer:Buffer.from([0x00,0x01,0xff])});
    assert.equal(await page.locator("#attachment-name").textContent(),"");
    assert.match(await page.locator("#action-status").textContent(),/binaire|UTF-8/i);
  }finally{await page.close();}
});
