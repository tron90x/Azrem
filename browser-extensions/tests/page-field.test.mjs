import {test,before,after} from "node:test";
import {chromium} from "@playwright/test";
import assert from "node:assert/strict";
import {pageField} from "../shared/page-field.mjs";
let browser;
before(async()=>{browser=await chromium.launch({headless:true});});after(async()=>{await browser?.close();});
async function fixture(html){const page=await browser.newPage();await page.route("http://field.test/**",route=>route.fulfill({contentType:"text/html",body:html}));await page.goto("http://field.test/");return page;}
const action=(page,...args)=>page.evaluate(({source,args})=>(0,eval)(`(${source})`)(...args),{source:pageField.toString(),args});
test("field replacement preserves surrounding text, emits input and never interprets HTML or submits",async()=>{
  const page=await fixture('<form onsubmit="window.submitted=true;return false"><textarea id="field">before SECRET after</textarea></form>');try{
    await page.locator("#field").focus();await page.evaluate(()=>{const e=document.querySelector("textarea");e.setSelectionRange(7,13);e.addEventListener("input",()=>window.events=(window.events||0)+1);});
    const captured=await action(page,"capture");assert.equal(captured.text,"SECRET");
    assert.equal((await action(page,"apply",captured.token,'<img src=x onerror="window.injected=true">')).ok,true);
    assert.equal(await page.locator("#field").inputValue(),'before <img src=x onerror="window.injected=true"> after');
    assert.equal(await page.evaluate(()=>window.events),1);assert.equal(await page.evaluate(()=>!!window.submitted||!!window.injected),false);
    assert.equal((await action(page,"apply",captured.token,"replay")).code,"field_changed");
  }finally{await page.close();}
});
test("stale, detached and navigated field targets cannot be overwritten",async()=>{
  const page=await fixture('<textarea id="field">original</textarea>');try{
    for(const change of [()=>{document.querySelector("textarea").value="user edit";},()=>{document.querySelector("textarea").remove();},()=>{history.pushState({},"","/changed");}]){
      await page.goto("http://field.test/");await page.locator("#field").focus();const captured=await action(page,"capture");await page.evaluate(change);assert.equal((await action(page,"apply",captured.token,"forbidden")).code,"field_changed");
    }
  }finally{await page.close();}
});
test("passwords, readonly controls, rich editors and oversized text are rejected",async()=>{
  const page=await fixture('<input id="password" type="password" value="secret"><input id="otp" autocomplete="one-time-code" value="123"><textarea id="readonly" readonly>private</textarea><div id="rich" contenteditable="true"><b>rich text</b></div><textarea id="large"></textarea>');try{
    for(const id of ["password","otp","readonly","rich"]){await page.locator(`#${id}`).focus();assert.equal((await action(page,"capture")).code,"unsupported_field");}
    await page.locator("#large").fill("é".repeat(13000));assert.equal((await action(page,"capture")).code,"text_limit");
  }finally{await page.close();}
});
test("plain contenteditable inserts text only, and beforeinput veto is respected",async()=>{
  const page=await fixture('<div id="plain" contenteditable="true">original text</div><textarea id="veto">keep me</textarea>');try{
    await page.locator("#plain").focus();const captured=await action(page,"capture");assert.equal((await action(page,"apply",captured.token,"<b>literal</b>")).ok,true);assert.equal(await page.locator("#plain").innerText(),"<b>literal</b>");assert.equal(await page.locator("#plain b").count(),0);
    await page.locator("#veto").focus();const veto=await action(page,"capture");await page.evaluate(()=>document.querySelector("textarea").addEventListener("beforeinput",event=>event.preventDefault()));assert.equal((await action(page,"apply",veto.token,"replace")).code,"field_changed");assert.equal(await page.locator("#veto").inputValue(),"keep me");
  }finally{await page.close();}
});
