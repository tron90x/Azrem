import {getCurrentWindow} from "@tauri-apps/api/window";
type ResizeDirection=Parameters<ReturnType<typeof getCurrentWindow>["startResizeDragging"]>[0];
import type {Messages} from "./i18n";
import type {ThemeId} from "./themes";
import {escapeHtml as escape} from "./key-list";
let maximized=false,fullscreen=false,focused=true;
let installed=false;
const icons={minimize:'<path d="M5 12h14"/>',maximize:'<rect x="5" y="5" width="14" height="14" rx="1"/>',restore:'<path d="M8 5V3h13v13h-2M3 8h13v13H3z"/>',close:'<path d="m6 6 12 12M18 6 6 18"/>'};
const svg=(shape:string)=>`<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true">${shape}</svg>`;
export function windowChromeHtml(m:Messages,version:string,desktop:boolean){
  const disabled=desktop?"":"disabled";
  return `<div id="window-titlebar" class="window-titlebar" data-focused="${focused}" role="toolbar" aria-label="${escape(m.windowControls)}"><div class="window-drag-area" data-window-drag title="${escape(m.windowDrag)}"><img src="/azrem.svg" alt="" width="20" height="20"><span>Azrem</span><small>${escape(version)}</small></div><div class="window-buttons"><button type="button" data-window-action="minimize" aria-label="${escape(m.windowMinimize)}" title="${escape(m.windowMinimize)}" ${disabled}>${svg(icons.minimize)}</button><button type="button" data-window-action="maximize" aria-label="${escape(maximized?m.windowRestore:m.windowMaximize)}" title="${escape(maximized?m.windowRestore:m.windowMaximize)}" ${disabled}>${svg(maximized?icons.restore:icons.maximize)}</button><button type="button" data-window-action="close" aria-label="${escape(m.windowClose)}" title="${escape(m.windowClose)}" ${disabled}>${svg(icons.close)}</button></div></div>${["North","South","East","West","NorthEast","NorthWest","SouthEast","SouthWest"].map(direction=>`<div class="window-resize-handle resize-${direction.toLowerCase()}" data-window-resize="${direction}" aria-hidden="true"></div>`).join("")}`;
}
export async function setWindowTheme(theme:ThemeId,desktop:boolean){if(desktop)await getCurrentWindow().setDecorations(theme==="azrem");}
export function installWindowChrome(desktop:boolean,messages:()=>Messages,onError:(error:unknown)=>void){
  if(!desktop||installed)return;installed=true;
  const native=getCurrentWindow();let reading=false,again=false,stopped=false;
  const refresh=async()=>{
    if(reading){again=true;return;}reading=true;
    try{const values=await Promise.all([native.isMaximized(),native.isFullscreen()]);maximized=values[0]===true;fullscreen=values[1]===true;sync();}catch{/* Native state can disappear during normal close. */}
    finally{reading=false;if(again&&!stopped){again=false;void refresh();}}
  };
  const sync=()=>{
    document.documentElement.dataset.windowMaximized=String(maximized);document.documentElement.dataset.windowFullscreen=String(fullscreen);
    const bar=document.getElementById("window-titlebar");if(bar)bar.dataset.focused=String(focused);
    const button=document.querySelector<HTMLButtonElement>('[data-window-action="maximize"]');if(button){const label=maximized?messages().windowRestore:messages().windowMaximize;button.setAttribute("aria-label",label);button.title=label;button.innerHTML=svg(maximized?icons.restore:icons.maximize);}
  };
  const run=(operation:Promise<unknown>)=>{void operation.catch(onError);};
  document.addEventListener("click",event=>{const button=(event.target as Element)?.closest<HTMLButtonElement>("[data-window-action]");if(!button||button.disabled)return;switch(button.dataset.windowAction){case"minimize":run(native.minimize());break;case"maximize":run(native.toggleMaximize().then(refresh));break;case"close":run(native.close());break;}});
  document.addEventListener("pointerdown",event=>{
    if(event.button!==0||!event.isPrimary)return;const target=event.target as Element;
    const resize=target.closest<HTMLElement>("[data-window-resize]");if(resize){event.preventDefault();run(native.startResizeDragging(resize.dataset.windowResize as ResizeDirection));return;}
  });
  document.addEventListener("mousedown",event=>{if(event.button!==0||!(event.target as Element)?.closest("[data-window-drag]"))return;event.preventDefault();if(event.detail===2)run(native.toggleMaximize().then(refresh));else run(native.startDragging());});
  const unlisten: (()=>void)[]=[];
  void native.onResized(()=>{void refresh();}).then(stop=>{if(stopped)stop();else unlisten.push(stop);}).catch(()=>{});
  void native.onFocusChanged(event=>{focused=event.payload;sync();}).then(stop=>{if(stopped)stop();else unlisten.push(stop);}).catch(()=>{});
  window.addEventListener("pagehide",()=>{stopped=true;for(const stop of unlisten)stop();},{once:true});
  void refresh();
}
