import {HOST,PANEL_PORT,allowedSender,validPanelRequest,validateReply} from "./protocol.mjs";
export function installBroker(api){
  let panels=0;
  api.action?.onClicked?.addListener(tab=>{if(Number.isInteger(tab.id)&&/^https?:\/\//.test(tab.url??""))void api.windows.create({url:api.runtime.getURL(`panel.html?tab=${tab.id}`),type:"popup",width:640,height:760});else void api.windows.create({url:api.runtime.getURL("panel.html"),type:"popup",width:640,height:760});});
  api.runtime.onConnect.addListener(panel=>{
    if(panel.name!==PANEL_PORT||!allowedSender(panel.sender,api.runtime)||panels>=2){panel.disconnect();return;}panels++;
    let native=null,pending=null,sequence=0,closed=false;
    const post=message=>{if(!closed)try{panel.postMessage(message);}catch{/* Panel already closed. */}};
    const clear=()=>{if(pending){clearTimeout(pending.timer);pending=null;}};
    const closeNative=()=>{const old=native;native=null;if(old)try{old.disconnect();}catch{}};
    const fail=code=>{const id=pending?.id;clear();if(id)post({kind:"error",id,code});else post({kind:"disconnected",code});closeNative();};
    const connect=()=>{
      if(native)return native;
      const connection=api.runtime.connectNative(HOST);native=connection;
      connection.onMessage.addListener(reply=>{
        if(native!==connection)return;
        if(!pending)return fail("invalid_response");
        try{const result=validateReply(reply,pending.nativeId,pending.operation);const id=pending.id;clear();post({kind:"result",id,result});}
        catch(error){const code=error instanceof Error?error.message:"invalid_response";fail(code);}
      });
      connection.onDisconnect.addListener(()=>{void api.runtime.lastError;if(native===connection){native=null;fail("native_disconnected");}});
      return connection;
    };
    panel.onMessage.addListener(message=>{
      if(!validPanelRequest(message)){post({kind:"error",id:typeof message?.id==="string"&&/^[a-zA-Z0-9._-]{1,64}$/.test(message.id)?message.id:null,code:"invalid_request"});return;}
      if(pending){post({kind:"error",id:message.id,code:"busy"});return;}
      try{const connection=connect();const nativeId=`n${++sequence}`;pending={id:message.id,nativeId,operation:message.operation,timer:setTimeout(()=>fail("request_timeout"),12000)};connection.postMessage({api_version:1,request_id:nativeId,operation:message.operation});}
      catch{fail("native_unavailable");}
    });
    panel.onDisconnect.addListener(()=>{if(closed)return;closed=true;panels--;clear();closeNative();});
  });
}
const api=globalThis.browser??globalThis.chrome;
if(api?.runtime?.onConnect)installBroker(api);
