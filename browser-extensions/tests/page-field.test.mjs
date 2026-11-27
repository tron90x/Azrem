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
test("passwords, readonly controls, unsafe containers and oversized text are rejected",async()=>{
  const page=await fixture('<input id="password" type="password" value="secret"><input id="otp" autocomplete="one-time-code" value="123"><textarea id="readonly" readonly>private</textarea><div id="unsafe" contenteditable="true">ok<input type="password" value="x"></div><textarea id="large"></textarea>');try{
    for(const id of ["password","otp","readonly","unsafe"]){await page.locator(`#${id}`).focus();assert.equal((await action(page,"capture")).code,"unsupported_field");}
    await page.locator("#large").fill("é".repeat(13000));assert.equal((await action(page,"capture")).code,"text_limit");
  }finally{await page.close();}
});
test("rich contenteditable, same-origin WYSIWYG iframe and shadow DOM capture and replace as literal text",async()=>{
  const page=await fixture('<div id="rich" contenteditable="true"><p>Hello <b>world</b></p><p>Second line</p></div><iframe id="wysiwyg" srcdoc="<!doctype html><body contenteditable=true><p>Iframe <em>draft</em></p></body>"></iframe><div id="host"></div>');try{
    // 1. Complex rich contenteditable
    await page.locator("#rich").focus();
    const richCap=await action(page,"capture");assert.equal(richCap.ok,true);assert.match(richCap.text,/Hello world[\s\S]*Second line/);
    assert.equal((await action(page,"apply",richCap.token,"-----BEGIN PGP MESSAGE-----\n<img src=x onerror=1>\n-----END PGP MESSAGE-----")).ok,true);
    assert.equal(await page.locator("#rich img").count(),0);
    assert.equal(await page.locator("#rich b").count(),0);
    assert.match(await page.locator("#rich").innerText(),/BEGIN PGP MESSAGE[\s\S]*<img src=x onerror=1>[\s\S]*END PGP MESSAGE/);

    // 2. Same-origin WYSIWYG iframe (e.g. TinyMCE / Roundcube HTML)
    await page.frameLocator("#wysiwyg").locator("body").click();
    const frameCap=await action(page,"capture");assert.equal(frameCap.ok,true);assert.equal(frameCap.text.trim(),"Iframe draft");
    assert.equal((await action(page,"apply",frameCap.token,"<b>safe literal</b>\nline 2")).ok,true);
    assert.equal(await page.frameLocator("#wysiwyg").locator("b").count(),0);
    assert.match(await page.frameLocator("#wysiwyg").locator("body").innerText(),/<b>safe literal<\/b>\nline 2/);

    // 3. Stale iframe navigation cannot overwrite
    await page.frameLocator("#wysiwyg").locator("body").click();
    const staleCap=await action(page,"capture");assert.equal(staleCap.ok,true);
    await page.evaluate(()=>{document.querySelector("#wysiwyg").srcdoc="<body contenteditable=true>navigated</body>";});
    await page.waitForTimeout(100);
    assert.equal((await action(page,"apply",staleCap.token,"forbidden")).code,"field_changed");

    // 4. Open Shadow DOM textarea
    await page.evaluate(()=>{const h=document.querySelector("#host");const s=h.attachShadow({mode:"open"});const t=document.createElement("textarea");t.value="shadow secret";s.appendChild(t);t.focus();});
    const shadowCap=await action(page,"capture");assert.equal(shadowCap.ok,true);assert.equal(shadowCap.text,"shadow secret");
    assert.equal((await action(page,"apply",shadowCap.token,"shadow encrypted")).ok,true);
    assert.equal(await page.evaluate(()=>document.querySelector("#host").shadowRoot.querySelector("textarea").value),"shadow encrypted");
  }finally{await page.close();}
});
test("plain contenteditable inserts text only, and beforeinput veto is respected",async()=>{
  const page=await fixture('<div id="plain" contenteditable="true">original text</div><textarea id="veto">keep me</textarea>');try{
    await page.locator("#plain").focus();const captured=await action(page,"capture");assert.equal((await action(page,"apply",captured.token,"<b>literal</b>")).ok,true);assert.equal(await page.locator("#plain").innerText(),"<b>literal</b>");assert.equal(await page.locator("#plain b").count(),0);
    await page.locator("#veto").focus();const veto=await action(page,"capture");await page.evaluate(()=>document.querySelector("textarea").addEventListener("beforeinput",event=>event.preventDefault()));assert.equal((await action(page,"apply",veto.token,"replace")).code,"field_changed");assert.equal(await page.locator("#veto").inputValue(),"keep me");
  }finally{await page.close();}
});
