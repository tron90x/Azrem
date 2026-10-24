/** Runs only in the browser's isolated world, on explicit activeTab gestures. */
export function pageField(action,token="",replacement=""){
  const stateName="__azremExplicitFieldV1";
  const fail=code=>({ok:false,code});
  if(!/^https?:$/.test(location.protocol)||window!==window.top)return fail("unsupported_field");
  const value=node=>node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement?node.value:node.textContent;
  const eligible=node=>node instanceof HTMLTextAreaElement&&!node.disabled&&!node.readOnly||node instanceof HTMLInputElement&&["text","search"].includes(node.type)&&!node.disabled&&!node.readOnly||node instanceof HTMLElement&&node.isContentEditable&&[...node.childNodes].every(n=>n.nodeType===Node.TEXT_NODE);
  if(action==="release"){delete globalThis[stateName];return {ok:true};}
  if(action==="capture"){
    delete globalThis[stateName];const node=document.activeElement;
    if(!eligible(node)||/password|one-time-code/i.test(node.autocomplete??"")||!node.getClientRects().length||getComputedStyle(node).visibility!=="visible")return fail("unsupported_field");
    const original=value(node);let start=0,end=original.length;
    if(typeof node.selectionStart==="number"&&node.selectionEnd>node.selectionStart){start=node.selectionStart;end=node.selectionEnd;}
    else if(node.isContentEditable){const selection=getSelection();if(selection?.rangeCount&&!selection.isCollapsed){const range=selection.getRangeAt(0);if(!node.contains(range.commonAncestorContainer))return fail("unsupported_field");const before=range.cloneRange();before.selectNodeContents(node);before.setEnd(range.startContainer,range.startOffset);start=before.toString().length;end=start+range.toString().length;}}
    const text=original.slice(start,end);if(!text||new TextEncoder().encode(text).length>24*1024)return fail("text_limit");
    const id=Array.from(crypto.getRandomValues(new Uint8Array(32)),b=>b.toString(16).padStart(2,"0")).join("");globalThis[stateName]={id,node,original,start,end,url:location.href};
    return {ok:true,token:id,text,origin:location.origin};
  }
  const state=globalThis[stateName];
  if(action!=="apply"||!state||token!==state.id||!state.node.isConnected||!eligible(state.node)||location.href!==state.url||value(state.node)!==state.original||typeof replacement!=="string"||new TextEncoder().encode(replacement).length>262144)return fail("field_changed");
  const {node,original,start,end}=state;
  // Never bypass a site's beforeinput veto; it may also change the field.
  if(!node.dispatchEvent(new InputEvent("beforeinput",{inputType:"insertReplacementText",data:replacement,bubbles:true,cancelable:true}))||value(node)!==original||!node.isConnected||!eligible(node))return fail("field_changed");
  const next=original.slice(0,start)+replacement+original.slice(end);
  if(node instanceof HTMLInputElement||node instanceof HTMLTextAreaElement){const setter=Object.getOwnPropertyDescriptor(node instanceof HTMLInputElement?HTMLInputElement.prototype:HTMLTextAreaElement.prototype,"value").set;setter.call(node,next);node.setSelectionRange(start,start+replacement.length);}
  else node.textContent=next;
  delete globalThis[stateName];node.dispatchEvent(new InputEvent("input",{inputType:"insertReplacementText",data:replacement,bubbles:true}));return {ok:true};
}
