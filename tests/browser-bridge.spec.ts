import {test,expect,type Page} from "@playwright/test";
async function fixture(page:Page,locked=false){
  await page.addInitScript((locked:boolean)=>{
    if(!localStorage.getItem("azrem-view-mode"))localStorage.setItem("azrem-view-mode","advanced");
    if(!localStorage.getItem("azrem-mode"))localStorage.setItem("azrem-mode","openpgp");
    const w=window as any,requests:any[]=[];let revision=0;let grants:any[]=locked?[{client:{browser:"firefox",extension_id:"fixture@example.invalid"},profile_id:"default",read_catalog:true}]:[];
    const preferences={language:"fr",default_mode:"openpgp",default_engine:"gnupg",armor:true,signature_mode:"detached",openpgp_profile:"rsa4096",pq_profile:"mlkem1024_mldsa87",keyserver:"https://keys.openpgp.org",autosave:true,restore_session:true,auto_lock_minutes:15,editor_font_size:13};
    const snapshot=()=>({openpgp:[],pq:[],unlocked:null,gpg_version:"test",engine_error:"",workspace:{base_directory:"/tmp/browser-fixture",active_id:"default",portable:false,revision:0,profiles:[{id:"default",name:"Default",directory:"/tmp/browser-fixture",external:false,available:true}]},application:{configured:locked,locked,revision:0,preferences,has_session:false,entries:[]}});
    const status=()=>({api_version:1,available:true,error:null,host_name:"app.azrem.browser",endpoint_file:"/tmp/browser-fixture/browser-bridge-endpoint.json",private_operations:true,pending:w.browserPending||[],policy:{revision,grants:structuredClone(grants)}});
    Object.assign(w,{isTauri:true,bridgeRequests:requests,__TAURI_INTERNALS__:{invoke:async(command:string,args:any)=>{
      if(command!=="azrem")return;
      const r=args.request;requests.push(structuredClone(r));
      if(r.kind==="extension_task_current"||r.kind==="file_job_current")return null;
      if(r.kind==="engines")return {gnupg:{version:"test",keys:[],error:""},rpgp:{version:"test",keys:[],rfc9980_algorithms:[]},extensions:{revision:0,providers:[]}};
      if(r.kind==="browser_bridge"){
        const op=r.operation;
        if(!["status","resolve_text"].includes(op.op)&&op.expected_revision!==revision)throw new Error("stale revision");
        if(op.op==="resolve_text")w.browserPending=[];
        if(op.op==="configure"){if(locked)throw new Error("vault locked");grants=op.clients.map((client:any)=>({client,profile_id:op.profile_id,read_catalog:true}));revision++;}
        if(op.op==="revoke_all"){grants=[];revision++;}
        return status();
      }
      return snapshot();
    }}});
  },locked);
}
test("browser catalog access is opt-in per profile and never consumes vault phrases",async({page})=>{
  await fixture(page);await page.goto("/");await page.locator('[data-page="workspaceProfiles"]').click();await expect(page.locator("#browser-firefox-ids")).toBeVisible();await expect(page.locator("#browser-bridge-enabled")).not.toBeChecked();
  await page.locator("#vault-create-password").fill("unrelated vault phrase");await page.evaluate(()=>{(window as any).vaultField=document.getElementById("vault-create-password");});await page.locator("#browser-bridge-refresh").click();await expect(page.locator("#browser-bridge-save")).toBeEnabled();await expect(page.locator("#vault-create-password")).toHaveValue("unrelated vault phrase");expect(await page.evaluate(()=>(window as any).vaultField===document.getElementById("vault-create-password"))).toBe(true);
  await page.locator("#browser-bridge-enabled").check();await page.locator("#browser-firefox-ids").fill("fixture@example.invalid\nfixture@example.invalid");await page.locator("#browser-chrome-ids").fill("a".repeat(32));await page.locator("#browser-bridge-save").click();
  await expect.poll(()=>page.evaluate(()=>(window as any).bridgeRequests.find((r:any)=>r.kind==="browser_bridge"&&r.operation.op==="configure")?.operation)).toMatchObject({profile_id:"default",expected_revision:0,clients:[{browser:"firefox",extension_id:"fixture@example.invalid"},{browser:"chrome",extension_id:"a".repeat(32)}]});
  const calls=await page.evaluate(()=>(window as any).bridgeRequests.filter((r:any)=>r.kind==="browser_bridge"));expect(JSON.stringify(calls)).not.toContain("unrelated vault phrase");await page.locator("#browser-bridge-revoke").click();await expect(page.locator("#browser-bridge-enabled")).not.toBeChecked();
});
test("a locked vault prevents authorization while global revocation remains available",async({page})=>{
  await fixture(page,true);await page.goto("/");await page.locator('[data-page="workspaceProfiles"]').click();await expect(page.locator("#browser-bridge-save")).toBeDisabled();await expect(page.locator("#browser-firefox-ids")).toBeDisabled();await expect(page.locator("#browser-bridge-revoke")).toBeEnabled();await page.locator("#browser-bridge-revoke").click();await expect(page.locator("#browser-bridge-revoke")).toBeDisabled();await expect.poll(()=>page.evaluate(()=>(window as any).bridgeRequests.find((r:any)=>r.operation?.op==="revoke_all")?.operation)).toMatchObject({op:"revoke_all",expected_revision:0});
});
test("enabling an empty browser allowlist is rejected without sending a configuration",async({page})=>{
  await fixture(page);await page.goto("/");await page.locator('[data-page="workspaceProfiles"]').click();await expect(page.locator("#browser-bridge-enabled")).toBeEnabled();await page.locator("#browser-bridge-enabled").check();await page.locator("#browser-bridge-save").click();await expect(page.locator("#status")).toContainText("au moins un identifiant");expect(await page.evaluate(()=>(window as any).bridgeRequests.some((r:any)=>r.operation?.op==="configure"))).toBe(false);
});
test("native browser approval displays escaped content and sends the key phrase only to its dedicated request",async({page})=>{
  await fixture(page);await page.goto("/");await page.evaluate(()=>{(window as any).browserPending=[{ticket:"a".repeat(64),client:{browser:"firefox",extension_id:"fixture@example.invalid"},request:{profile_id:"default",engine:"gnupg",action:"sign",origin:"https://fixture.invalid",text:'</textarea><img src=x onerror="window.injected=true">',signature:"",identity:"A".repeat(40),recipients:[],expected:"",require_pq:false}}];});
  await page.locator('[data-page="workspaceProfiles"]').click();
  await expect(page.locator("[data-browser-approve]")).toBeVisible();await expect(page.locator("#browser-integration img")).toHaveCount(0);await expect(page.locator("#browser-integration textarea[readonly]")).toHaveValue('</textarea><img src=x onerror="window.injected=true">');
  await page.locator("#vault-create-password").fill("unrelated vault phrase");await page.locator('[id^="browser-password-"]').fill("native key phrase");await page.locator("[data-browser-approve]").click();await expect(page.locator("[data-browser-approve]")).toHaveCount(0);
  const approval=await page.evaluate(()=>(window as any).bridgeRequests.find((r:any)=>r.operation?.op==="resolve_text"));expect(approval).toEqual({kind:"browser_bridge",operation:{op:"resolve_text",ticket:"a".repeat(64),approve:true,password:"native key phrase"}});await expect(page.locator("#vault-create-password")).toHaveValue("unrelated vault phrase");expect(await page.evaluate(()=>!!(window as any).injected)).toBe(false);
});
