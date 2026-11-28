/** Closed theme IDs; appearance never becomes executable profile/module data. */
export const themeIds=["azrem","material","fluent","high-contrast","nord","djurdjura","pax-romana"] as const;
export type ThemeId=typeof themeIds[number];
export const usesCustomChrome=(theme:ThemeId)=>theme!=="azrem";
export const parseTheme=(value:unknown):ThemeId=>themeIds.includes(value as ThemeId)?value as ThemeId:"azrem";
function readTheme():ThemeId{try{return parseTheme(localStorage.getItem("azrem-theme"));}catch{return "azrem";}}
let selected=readTheme();
export const currentTheme=()=>selected;
export function applyTheme(theme:ThemeId){selected=theme;document.documentElement.dataset.theme=theme;document.documentElement.dataset.customChrome=String(usesCustomChrome(theme));}
export function saveTheme(theme:ThemeId):boolean{applyTheme(theme);try{localStorage.setItem("azrem-theme",theme);return true;}catch{return false;}}
applyTheme(selected);

/** One bounded decorative state layer per interaction, never an HTML callback. */
export function installMaterialInteractions(){
  const ripple=(button:HTMLButtonElement,x:number,y:number)=>{
    if(currentTheme()!=="material"||button.disabled||matchMedia("(prefers-reduced-motion: reduce)").matches)return;
    button.querySelector(".material-ripple")?.remove();const rect=button.getBoundingClientRect(),size=Math.max(rect.width,rect.height)*2;
    const layer=document.createElement("span");layer.className="material-ripple";layer.setAttribute("aria-hidden","true");Object.assign(layer.style,{width:`${size}px`,height:`${size}px`,left:`${x-size/2}px`,top:`${y-size/2}px`});button.append(layer);setTimeout(()=>layer.remove(),650);
  };
  document.addEventListener("pointerdown",event=>{if(event.button!==0)return;const button=(event.target as Element)?.closest<HTMLButtonElement>("button");if(button){const rect=button.getBoundingClientRect();ripple(button,event.clientX-rect.left,event.clientY-rect.top);}});
  document.addEventListener("click",event=>{if(event.detail!==0)return;const button=(event.target as Element)?.closest<HTMLButtonElement>("button");if(button){const rect=button.getBoundingClientRect();ripple(button,rect.width/2,rect.height/2);}});
}
