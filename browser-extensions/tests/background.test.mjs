import test from "node:test";
import assert from "node:assert/strict";
import {installBroker} from "../shared/background.mjs";
import {PANEL_PORT} from "../shared/protocol.mjs";
function event(){const listeners=[];return {addListener:fn=>listeners.push(fn),emit:value=>{for(const fn of listeners)fn(value);}};}
function fixture(){let connect,opened=0;const sent=[],replies=[];const native={onMessage:event(),onDisconnect:event(),postMessage:m=>sent.push(m),disconnect(){this.closed=true;this.onDisconnect.emit();}};const api={runtime:{id:"fixture",getURL:p=>`chrome-extension://fixture/${p}`,onConnect:{addListener:fn=>{connect=fn;}},connectNative:()=>{opened++;return native;}}};const panel={name:PANEL_PORT,sender:{id:"fixture",url:api.runtime.getURL("panel.html")},onMessage:event(),onDisconnect:event(),postMessage:m=>replies.push(m),disconnect(){this.closed=true;this.onDisconnect.emit();}};installBroker(api);return {api,panel,native,sent,replies,connect:p=>connect(p),opened:()=>opened};}
test("untrusted extension contexts cannot open Native Messaging",()=>{const f=fixture();f.panel.sender.url="https://example.invalid/";f.connect(f.panel);assert(f.panel.closed);assert.equal(f.opened(),0);});
test("unknown or private requests are rejected before opening the host",()=>{const f=fixture();f.connect(f.panel);f.panel.onMessage.emit({kind:"request",id:"ui1",operation:{op:"sign",private_key:"blocked"}});assert.equal(f.opened(),0);assert.equal(f.replies[0].code,"invalid_request");f.panel.disconnect();});
test("the broker correlates native responses and closes the host with the panel",()=>{const f=fixture();f.connect(f.panel);f.panel.onMessage.emit({kind:"request",id:"ui1",operation:{op:"status"}});assert.equal(f.sent[0].operation.op,"status");f.native.onMessage.emit({api_version:1,request_id:f.sent[0].request_id,ok:true,result:{type:"status",active_profile_id:"default",catalog_authorized:true,locked:false}});assert.equal(f.replies[0].id,"ui1");assert.equal(f.replies[0].result.type,"status");f.panel.disconnect();assert(f.native.closed);});
test("malformed native results clear pending work instead of reaching the panel",()=>{const f=fixture();f.connect(f.panel);f.panel.onMessage.emit({kind:"request",id:"ui1",operation:{op:"status"}});f.native.onMessage.emit({api_version:1,request_id:"wrong",ok:true,result:{type:"status",active_profile_id:"default",catalog_authorized:true,locked:false}});assert.equal(f.replies[0].code,"invalid_response");assert(f.native.closed);f.panel.disconnect();});
test("a late reply from an old host cannot close a replacement connection",()=>{
  const f=fixture();f.connect(f.panel);
  f.panel.onMessage.emit({kind:"request",id:"ui1",operation:{op:"status"}});
  f.native.onDisconnect.emit();
  const replacement={onMessage:event(),onDisconnect:event(),postMessage:m=>f.sent.push(m),disconnect(){this.closed=true;}};
  f.api.runtime.connectNative=()=>replacement;
  f.panel.onMessage.emit({kind:"request",id:"ui2",operation:{op:"status"}});
  const count=f.replies.length;
  f.native.onMessage.emit({});assert.equal(f.replies.length,count);assert(!replacement.closed);
  replacement.onMessage.emit({api_version:1,request_id:f.sent.at(-1).request_id,ok:true,result:{type:"status",active_profile_id:"default",catalog_authorized:true,locked:false}});
  assert.equal(f.replies.at(-1).id,"ui2");f.panel.disconnect();
});
