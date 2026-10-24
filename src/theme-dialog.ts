import {currentTheme,usesCustomChrome} from "./themes";
import type {Messages} from "./i18n";
let pending:Promise<boolean>|null=null;
/** Preserve native Azrem confirmations; custom skins own their modal surface. */
export function confirmThemed(message:string,m:Messages):Promise<boolean>{
  if(!usesCustomChrome(currentTheme()))return Promise.resolve(window.confirm(message));
  if(pending)return pending;
  const previous=document.activeElement as HTMLElement|null;
  const dialog=document.createElement("dialog");dialog.className="theme-confirm";dialog.setAttribute("aria-labelledby","theme-confirm-title");dialog.setAttribute("aria-describedby","theme-confirm-message");
  const title=document.createElement("h2");title.id="theme-confirm-title";title.textContent=m.confirmTitle;
  const body=document.createElement("p");body.id="theme-confirm-message";body.textContent=message;
  const actions=document.createElement("div");actions.className="actions";
  const cancel=document.createElement("button");cancel.type="button";cancel.className="secondary";cancel.textContent=m.confirmCancel;
  const accept=document.createElement("button");accept.type="button";accept.className="primary";accept.textContent=m.confirmAccept;
  actions.append(cancel,accept);dialog.append(title,body,actions);
  pending=new Promise<boolean>(resolve=>{
    const finish=(accepted:boolean)=>{dialog.close();dialog.remove();pending=null;if(previous?.isConnected)previous.focus({preventScroll:true});resolve(accepted);};
    cancel.addEventListener("click",()=>finish(false));accept.addEventListener("click",()=>finish(true));dialog.addEventListener("cancel",event=>{event.preventDefault();finish(false);});
    document.body.append(dialog);dialog.showModal();cancel.focus();
  });return pending;
}
