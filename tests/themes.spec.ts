import {test,expect,type Page} from "@playwright/test";

async function desktop(page:Page){
  await page.addInitScript(()=>{
    if(!localStorage.getItem("azrem-view-mode"))localStorage.setItem("azrem-view-mode","advanced");
    if(!localStorage.getItem("azrem-mode"))localStorage.setItem("azrem-mode","openpgp");
    const calls:{command:string;args:any}[]=[],callbacks:Function[]=[],events:Record<string,number>={};let maximized=false;
    const catalog={gnupg:{version:"test",keys:[],error:""},rpgp:{version:"test",keys:[],rfc9980_algorithms:[]},extensions:{revision:0,providers:[]},modules:{revision:0,modules:[],publishers:{revision:0,publishers:[]}}};
    const snapshot={openpgp:[],pq:[],unlocked:null,gpg_version:"test",engine_error:"",workspace:{base_directory:"/tmp/theme-fixture",active_id:"default",portable:false,revision:0,profiles:[{id:"default",name:"Default",directory:"/tmp/theme-fixture",external:false,available:true}]}};
    const w=window as any;
    Object.assign(w,{isTauri:true,windowCalls:calls,batchRunning:false,destroyedWindows:0,failDecorations:false,__TAURI_EVENT_PLUGIN_INTERNALS__:{unregisterListener:()=>{}},__TAURI_INTERNALS__:{
      metadata:{currentWindow:{label:"main"},currentWebview:{label:"main"}},
      transformCallback:(callback:Function)=>callbacks.push(callback)-1,
      unregisterCallback:()=>{},
      invoke:async(command:string,args:any={})=>{
        if(command.startsWith("plugin:window|")){
          calls.push({command,args:structuredClone(args)});
          if(command==="plugin:window|set_decorations"&&w.failDecorations)throw new Error("decoration failure fixture");
          if(command==="plugin:window|set_decorations"&&w.holdDecorations)await new Promise(resolve=>{w.releaseDecorations=resolve;});
          if(command==="plugin:window|is_maximized")return maximized;
          if(command==="plugin:window|is_fullscreen")return false;
          if(command==="plugin:window|toggle_maximize"){maximized=!maximized;return;}
          if(command==="plugin:window|destroy"){w.destroyedWindows++;return;}
          if(command==="plugin:window|close"){const handler=events["tauri://close-requested"];if(handler!==undefined)await callbacks[handler]({event:"tauri://close-requested",id:1,payload:null});return;}
          return;
        }
        if(command==="plugin:event|listen"){events[args.event]=args.handler;return args.handler;}
        if(command==="plugin:event|unlisten")return;
        if(command!=="azrem")return;
        const r=args.request;
        if(r.kind==="extension_task_current"||r.kind==="file_job_current")return null;
        if(r.kind==="file_job_running")return {running:w.batchRunning};
        if(r.kind==="engines")return catalog;
        return snapshot;
      }
    }});
    w.nativeCloseReady=()=>events["tauri://close-requested"]!==undefined;
  });
}

test("Material changes the complete skin offline and preserves live fields when switched",async({page})=>{
  await desktop(page);const external:string[]=[];page.on("request",r=>{if(/^https?:/.test(r.url())&&!r.url().startsWith("http://127.0.0.1:1430"))external.push(r.url());});
  await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await expect(page.locator("html")).toHaveAttribute("data-theme","azrem");await expect(page.locator("#window-titlebar")).toBeHidden();
  await expect(page.locator("html")).toHaveCSS("background-color","rgb(16, 21, 28)");await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("background-color","rgb(156, 232, 206)");
  await page.locator("#input").fill("unchanged document text");await page.locator("#pgp-options > summary").click();await page.locator("#operation-password").fill("theme fixture private phrase");await page.evaluate(()=>{(window as any).originalInput=document.getElementById("input");});
  await page.locator("#theme-select").selectOption("material");await expect(page.locator("html")).toHaveAttribute("data-theme","material");
  await expect(page.locator("#input")).toHaveValue("unchanged document text");await expect(page.locator("#operation-password")).toHaveValue("theme fixture private phrase");expect(await page.evaluate(()=>(window as any).originalInput===document.getElementById("input"))).toBe(true);
  await expect(page.locator("#window-titlebar")).toBeVisible();await expect(page.locator("html")).toHaveCSS("background-color","rgb(255, 251, 254)");await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("background-color","rgb(103, 80, 164)");await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("border-radius","20px");await expect(page.locator("#input")).toHaveCSS("border-radius","4px");
  await page.evaluate(()=>document.fonts.load('500 14px Roboto',"ƔɣƐɛḌḍṬṭṢṣẒẓḤḥČč"));expect(await page.evaluate(()=>document.fonts.check('500 14px Roboto',"ƔɣƐɛḌḍṬṭṢṣẒẓḤḥČč"))).toBe(true);await expect(page.locator("body")).toHaveCSS("font-family",/Roboto/);
  await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:"/tmp/opencode/azrem-material-theme.png"});
  await page.locator("#theme-select").selectOption("azrem");await expect(page.locator("html")).toHaveAttribute("data-theme","azrem");await expect(page.locator("#window-titlebar")).toBeHidden();await expect(page.locator("#operation-password")).toHaveValue("theme fixture private phrase");await expect(page.locator("html")).toHaveCSS("background-color","rgb(16, 21, 28)");
  expect(external).toEqual([]);
});

test("Material is remembered across restart and covers every application page",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("material");await expect(page.locator("html")).toHaveAttribute("data-theme","material");await page.reload();await expect(page.locator("#input")).toBeEnabled();await expect(page.locator("#theme-select")).toHaveValue("material");
  for(const name of ["identities","organization","keyservers","workspaceProfiles","engines","roadmap","workspace"]){
    await page.locator(`[data-page="${name}"]`).click();await expect(page.locator("#window-titlebar")).toBeVisible();
    const residual=await page.locator("main .panel,main .metadata-card,main input,main textarea,main select").evaluateAll(elements=>elements.filter(e=>(e as HTMLElement).offsetWidth>0&&["rgb(22, 31, 40)","rgb(16, 25, 31)","rgb(16, 23, 31)"].includes(getComputedStyle(e).backgroundColor)).map(e=>e.id||e.className));expect(residual,name).toEqual([]);
  }
  await page.locator('[data-page="roadmap"]').click();await page.locator(".font-license summary").click();await expect(page.locator(".font-license")).toContainText("SIL OPEN FONT LICENSE Version 1.1");
});

test("Material window controls use native actions and preserve the close guard",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("material");await expect.poll(()=>page.evaluate(()=>(window as any).nativeCloseReady())).toBe(true);
  await page.getByRole("button",{name:"Réduire",exact:true}).click();await page.getByRole("button",{name:"Agrandir",exact:true}).click();await expect(page.getByRole("button",{name:"Restaurer",exact:true})).toBeVisible();await page.getByRole("button",{name:"Restaurer",exact:true}).click();
  await page.locator("[data-window-drag]").dispatchEvent("mousedown",{button:0,detail:1});await page.locator('[data-window-resize="SouthEast"]').dispatchEvent("pointerdown",{button:0,isPrimary:true});
  await expect.poll(()=>page.evaluate(()=>(window as any).windowCalls.map((c:any)=>c.command))).toEqual(expect.arrayContaining(["plugin:window|set_decorations","plugin:window|minimize","plugin:window|toggle_maximize","plugin:window|start_dragging","plugin:window|start_resize_dragging"]));
  expect(await page.evaluate(()=>(window as any).windowCalls.find((c:any)=>c.command==="plugin:window|set_decorations").args.value)).toBe(false);
  await page.evaluate(()=>{(window as any).batchRunning=true;});await page.getByRole("button",{name:"Fermer",exact:true}).click();expect(await page.evaluate(()=>(window as any).destroyedWindows)).toBe(0);
  await page.evaluate(()=>{(window as any).batchRunning=false;});await page.getByRole("button",{name:"Fermer",exact:true}).click();await expect.poll(()=>page.evaluate(()=>(window as any).destroyedWindows)).toBe(1);
});

test("Material confirmations are modal, cancellable and protect unsaved documents",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("material");await page.locator("#input").fill("keep this draft");await page.locator("#close-document").click();
  await expect(page.getByRole("dialog",{name:"Confirmation"})).toBeVisible();await expect(page.getByRole("button",{name:"Annuler",exact:true})).toBeFocused();await page.keyboard.press("Control+t");await expect(page.locator("[data-document]")).toHaveCount(1);await page.keyboard.press("Escape");await expect(page.locator("#input")).toHaveValue("keep this draft");
  await page.locator("#close-document").click();await page.getByRole("button",{name:"Confirmer",exact:true}).click();await expect(page.locator("#input")).toHaveValue("");
});

test("decoration failures leave the original theme and document intact",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#input").fill("preserved on failure");await page.evaluate(()=>{(window as any).failDecorations=true;});await page.locator("#theme-select").selectOption("material");await expect(page.locator("#theme-select")).toHaveValue("azrem");await expect(page.locator("#window-titlebar")).toBeHidden();await expect(page.locator("#input")).toHaveValue("preserved on failure");await expect(page.locator("#status")).toContainText("decoration failure fixture");
});
test("theme selection stays pending until native decorations acknowledge the change",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.evaluate(()=>{(window as any).holdDecorations=true;});await page.locator("#theme-select").selectOption("material");await expect(page.locator("#theme-select")).toBeDisabled();await expect(page.locator("#theme-select")).toHaveValue("material");await expect(page.locator("html")).toHaveAttribute("data-theme","azrem");await page.evaluate(()=>{(window as any).releaseDecorations();});await expect(page.locator("html")).toHaveAttribute("data-theme","material");await expect(page.locator("#theme-select")).toBeEnabled();
});

test("Kabyle uses sifeḍ and taskint in both themes",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#language").selectOption("kab");await page.locator('[data-page="engines"]').click();await expect(page.locator("#engine-export-public")).toHaveText("Sifeḍ tazayazt");await expect(page.locator("#module-register")).toHaveText("Sesten taskint n uzegrir");await page.locator("#theme-select").selectOption("material");await expect(page.locator("#module-register")).toHaveText("Sesten taskint n uzegrir");await expect(page.locator("#engine-export-private")).toHaveText("Sifeḍ tusligt yettwammesten");
});

test("Fluent supplies an opaque full desktop skin with local Noto typography",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#input").fill("Fluent draft");await page.locator("#theme-select").selectOption("fluent");
  await expect(page.locator("html")).toHaveAttribute("data-theme","fluent");await expect(page.locator("#window-titlebar")).toBeVisible();await expect(page.locator("html")).toHaveCSS("background-color","rgb(32, 32, 32)");await expect(page.locator("body")).toHaveCSS("font-family",/Noto Sans/);await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("border-radius","4px");await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("background-color","rgb(96, 205, 255)");
  await page.evaluate(()=>document.fonts.load('600 14px "Noto Sans"',"ƔɣƐɛḌḍṬṭṢṣẒẓḤḥČč"));
  for(const name of ["identities","organization","keyservers","workspaceProfiles","engines","roadmap","workspace"]){await page.locator(`[data-page="${name}"]`).click();const colors=await page.locator("main .panel").evaluateAll(es=>es.map(e=>getComputedStyle(e).backgroundColor));expect(colors.every(c=>c==="rgb(43, 43, 43)"),name).toBe(true);}
  await expect(page.locator("#input")).toHaveValue("Fluent draft");await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:"/tmp/opencode/azrem-fluent-theme.png"});await page.reload();await expect(page.locator("#theme-select")).toHaveValue("fluent");
});

test("High contrast provides readable controls, non-color states and a strong keyboard focus",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("high-contrast");await expect(page.locator("html")).toHaveCSS("background-color","rgb(0, 0, 0)");await expect(page.locator("body")).toHaveCSS("font-family",/Atkinson Hyperlegible/);await expect(page.locator("#input")).toHaveCSS("font-size","16px");await page.locator("#input").focus();await expect(page.locator("#input")).toHaveCSS("outline-width","4px");await expect(page.locator('[data-page="workspace"]')).toHaveAttribute("aria-current","page");await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("min-height","44px");
  await page.evaluate(()=>document.fonts.load('400 16px "Atkinson Hyperlegible"',"ƔɣƐɛḌḍṬṭṢṣẒẓḤḥČč"));
  const ratios=await page.evaluate(()=>{const rgb=(s:string)=>s.match(/[\d.]+/g)!.slice(0,3).map(Number);const lum=(a:number[])=>a.map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4;}).reduce((n,v,i)=>n+v*[.2126,.7152,.0722][i],0);const ratio=(a:string,b:string)=>{const [x,y]=[lum(rgb(a)),lum(rgb(b))].sort((a,b)=>b-a);return(x+.05)/(y+.05);};const input=getComputedStyle(document.getElementById("input")!),button=getComputedStyle(document.querySelector('[data-action="encrypt"]')!);return [ratio(input.color,input.backgroundColor),ratio(button.color,button.backgroundColor)];});expect(ratios.every(r=>r>=7)).toBe(true);
  await page.locator('[data-page="engines"]').click();await expect(page.locator("#engine-use-output")).toHaveCSS("opacity","1");await expect(page.locator("#engine-use-output")).toHaveCSS("border-top-style","dashed");await page.locator('[data-page="workspace"]').click();await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:"/tmp/opencode/azrem-high-contrast-theme.png"});await page.reload();await expect(page.locator("#theme-select")).toHaveValue("high-contrast");
});

test("Nord styles all pages with polar-night surfaces and local Plex fonts",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("nord");await expect(page.locator("html")).toHaveCSS("background-color","rgb(46, 52, 64)");await expect(page.locator("body")).toHaveCSS("font-family",/IBM Plex Sans/);await expect(page.locator("footer code")).toHaveCSS("font-family",/IBM Plex Mono/);await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("border-radius","6px");
  await page.evaluate(async()=>{await document.fonts.load('400 14px "IBM Plex Sans"',"ƔɣƐɛḌḍṬṭṢṣẒẓḤḥČč");await document.fonts.load('400 12px "IBM Plex Mono"',"0123456789ABCDEF");});
  for(const name of ["identities","organization","keyservers","workspaceProfiles","engines","roadmap","workspace"]){await page.locator(`[data-page="${name}"]`).click();const colors=await page.locator("main .panel").evaluateAll(es=>es.map(e=>getComputedStyle(e).backgroundColor));expect(colors.every(c=>c==="rgb(59, 66, 82)"),name).toBe(true);}
  await page.evaluate(()=>window.scrollTo(0,0));await page.screenshot({path:"/tmp/opencode/azrem-nord-theme.png"});await page.reload();await expect(page.locator("#theme-select")).toHaveValue("nord");
});

test("Djurdjura styles all pages with twilight indigo surfaces, frosted glass, amber accents and local Plex fonts",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("djurdjura");await expect(page.locator("html")).toHaveCSS("background-color","rgb(18, 15, 33)");await expect(page.locator("body")).toHaveCSS("font-family",/IBM Plex Sans/);await expect(page.locator("footer code")).toHaveCSS("font-family",/IBM Plex Mono/);await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("border-radius","9px");
  for(const name of ["identities","organization","keyservers","workspaceProfiles","engines","roadmap","workspace"]){await page.locator(`[data-page="${name}"]`).click();const styles=await page.locator("main .panel").evaluateAll(es=>es.map(e=>({bg:getComputedStyle(e).backgroundColor,blur:getComputedStyle(e).backdropFilter})));expect(styles.every(s=>s.bg==="rgba(28, 22, 50, 0.78)"&&s.blur.includes("blur(16px)")),name).toBe(true);}
  await page.reload();await expect(page.locator("#theme-select")).toHaveValue("djurdjura");
});

test("Pax Romana styles all pages with imperial porphyry glass, aureus gold accents and local Plex fonts",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("pax-romana");await expect(page.locator("html")).toHaveCSS("background-color","rgb(22, 11, 15)");await expect(page.locator("body")).toHaveCSS("font-family",/IBM Plex Sans/);await expect(page.locator("footer code")).toHaveCSS("font-family",/IBM Plex Mono/);await expect(page.locator('[data-action="encrypt"]')).toHaveCSS("border-radius","9px");
  for(const name of ["identities","organization","keyservers","workspaceProfiles","engines","roadmap","workspace"]){await page.locator(`[data-page="${name}"]`).click();const styles=await page.locator("main .panel").evaluateAll(es=>es.map(e=>({bg:getComputedStyle(e).backgroundColor,blur:getComputedStyle(e).backdropFilter})));expect(styles.every(s=>s.bg==="rgba(34, 16, 22, 0.78)"&&s.blur.includes("blur(16px)")),name).toBe(true);}
  await page.reload();await expect(page.locator("#theme-select")).toHaveValue("pax-romana");
});

test("all seven skins switch without losing live fields or leaking palette state",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#input").fill("cross-theme draft");await page.locator("#pgp-options > summary").click();await page.locator("#operation-password").fill("cross-theme fixture phrase");await page.evaluate(()=>{(window as any).themeInput=document.getElementById("input");});
  for(const theme of ["fluent","high-contrast","nord","djurdjura","pax-romana","material","azrem","pax-romana","djurdjura","nord","high-contrast","fluent","azrem"]){await page.locator("#theme-select").selectOption(theme);await expect(page.locator("html")).toHaveAttribute("data-theme",theme);await expect(page.locator("#input")).toHaveValue("cross-theme draft");await expect(page.locator("#operation-password")).toHaveValue("cross-theme fixture phrase");expect(await page.evaluate(()=>(window as any).themeInput===document.getElementById("input"))).toBe(true);}
  await expect(page.locator("html")).toHaveCSS("background-color","rgb(16, 21, 28)");await expect(page.locator("#input")).toHaveCSS("font-size","13px");await expect(page.locator("#window-titlebar")).toBeHidden();
});

for(const theme of ["fluent","high-contrast","nord","djurdjura","pax-romana"]){
  test(`${theme} supplies themed confirmations and preserves native window guards`,async({page})=>{
    await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption(theme);await page.locator("#input").fill("protected draft");await page.locator("#close-document").click();await expect(page.getByRole("dialog",{name:"Confirmation"})).toBeVisible();await page.getByRole("button",{name:"Annuler",exact:true}).click();await expect(page.locator("#input")).toHaveValue("protected draft");
    await page.getByRole("button",{name:"Agrandir",exact:true}).click();await page.getByRole("button",{name:"Restaurer",exact:true}).click();await page.evaluate(()=>{(window as any).batchRunning=true;});await page.getByRole("button",{name:"Fermer",exact:true}).click();expect(await page.evaluate(()=>(window as any).destroyedWindows)).toBe(0);
    await page.locator("#language").selectOption("kab");await page.locator('[data-page="engines"]').click();await expect(page.locator("#module-register")).toHaveText("Sesten taskint n uzegrir");await expect(page.locator("#engine-export-public")).toHaveText("Sifeḍ tazayazt");
  });
}

test("unknown stored themes fall back to Azrem rather than loading external styles",async({page})=>{
  await desktop(page);await page.goto("/");await page.evaluate(()=>localStorage.setItem("azrem-theme","https://example.invalid/theme.css"));await page.reload();await expect(page.locator("#input")).toBeEnabled();await expect(page.locator("html")).toHaveAttribute("data-theme","azrem");await expect(page.locator("html")).toHaveAttribute("data-custom-chrome","false");await expect(page.locator("#window-titlebar")).toBeHidden();
});

test("high contrast respects forced system colors and keeps keyboard controls available",async({page})=>{
  await desktop(page);await page.goto("/");await expect(page.locator("#input")).toBeEnabled();await page.locator("#theme-select").selectOption("high-contrast");await page.emulateMedia({forcedColors:"active",reducedMotion:"reduce"});await page.locator("#input").focus();await expect(page.locator("#input")).toHaveCSS("outline-width","4px");await expect(page.locator("#input")).toBeEnabled();await expect(page.locator('[data-page="workspace"]')).toHaveAttribute("aria-current","page");
});
