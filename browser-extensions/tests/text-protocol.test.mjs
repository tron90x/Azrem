import test from "node:test";
import assert from "node:assert/strict";
import {validText,validOperation,validateReply} from "../shared/protocol.mjs";
const request=()=>({profile_id:"default",engine:"gnupg",action:"encrypt",origin:"https://example.invalid",text:"explicit field content",signature:"",recipients:["A".repeat(40)],identity:"",expected:"",require_pq:false});
test("text requests are closed and bound to operation-specific key roles and size limits",()=>{
  assert(validOperation({op:"propose_text",request:request()}));
  for(const alter of [r=>r.password="forbidden",r=>r.text="é".repeat(13000),r=>r.origin="file:///tmp/data",r=>r.recipients=[],r=>r.identity="A".repeat(40),r=>r.require_pq=true,r=>r.engine="sop"]){const r=request();alter(r);assert(!validText(r));}
  const sign={...request(),action:"sign",recipients:[],identity:"A".repeat(40)};assert(validText(sign));
  const verify={...request(),action:"verify",recipients:[],signature:"detached armored signature",expected:"B".repeat(40)};assert(validText(verify));
  const decrypt={...request(),action:"decrypt",recipients:[],engine:"rpgp",identity:"C".repeat(40),require_pq:true};assert(validText(decrypt));decrypt.identity="";assert(!validText(decrypt));
});
test("job results require matching tickets and cannot release content before approval or after failed verification",()=>{
  const ticket="a".repeat(64),operation={op:"text_result",ticket};
  const reply={api_version:1,request_id:"n1",ok:true,result:{type:"text_job",ticket,state:"done",text:"released",signature:null,verified:true,signers:["A".repeat(40)],error:null}};
  assert.equal(validateReply(reply,"n1",operation).text,"released");
  for(const alter of [r=>r.result.ticket="b".repeat(64),r=>r.result.state="awaiting_approval",r=>r.result.verified=false,r=>r.result.error="crypto_failed",r=>r.result.signers=[],r=>r.result.private_key="forbidden"]){const r=structuredClone(reply);alter(r);assert.throws(()=>validateReply(r,"n1",operation),/invalid_response/);}
});
