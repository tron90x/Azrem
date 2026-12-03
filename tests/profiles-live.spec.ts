import { test,expect,type Page } from "@playwright/test";

async function mockApplication(page:Page) {
  await page.addInitScript(()=>{
    if(!localStorage.getItem("azrem-view-mode"))localStorage.setItem("azrem-view-mode","advanced");
    if(!localStorage.getItem("azrem-mode"))localStorage.setItem("azrem-mode","openpgp");
    const defaults=()=>({language:"fr",default_mode:"openpgp",default_engine:"gnupg",armor:true,signature_mode:"detached",openpgp_profile:"rsa4096",pq_profile:"mlkem1024_mldsa87",keyserver:"https://keys.openpgp.org",autosave:true,restore_session:true,auto_lock_minutes:15,editor_font_size:13});
    const saved=JSON.parse(localStorage.getItem("test-profile-state")||"null")||{active:"default",revision:0,profiles:{default:{configured:false,revision:0,preferences:defaults(),entries:[],session:null,phrase:""},["1".repeat(32)]:{configured:false,revision:0,preferences:defaults(),entries:[],session:null,phrase:""}}};
    const requests:Record<string,any>[]=[];const unlocked:Record<string,boolean>={};const fp="A".repeat(40);
    const state=()=>saved.profiles[saved.active];const persist=()=>localStorage.setItem("test-profile-state",JSON.stringify(saved));
    const status=()=>({configured:state().configured,locked:state().configured&&!unlocked[saved.active],revision:state().revision,preferences:state().preferences,has_session:!!state().session,entries:state().configured&&!unlocked[saved.active]?[]:state().entries.map((entry:any)=>({id:entry.id,name:entry.name,kind:entry.kind,bytes:entry.content.length}))});
    const workspace=()=>({base_directory:"/tmp/live",active_id:saved.active,revision:saved.revision,portable:false,profiles:[{id:"default",name:"Default",directory:"/tmp/live",external:false,available:true},{id:"1".repeat(32),name:"Work",directory:"/tmp/live/work",external:false,available:true}]});
    const snapshot=()=>({openpgp:[{fingerprint:fp,label:"Alice",secret:true,sign:true,encrypt:true}],pq:[],unlocked:null,gpg_version:"GnuPG test",engine_error:"",workspace:workspace(),application:status()});
    Object.assign(window,{isTauri:true,liveRequests:requests,dialogPaths:[] as string[],__TAURI_INTERNALS__:{invoke:async(command:string,args:Record<string,any>)=>{
      if(command==="plugin:dialog|open")return (window as any).dialogPaths.shift()||"/tmp/import.gfp";
      if(command==="plugin:dialog|save")return "/tmp/"+String(args.options.defaultPath).split("/").at(-1);
      if(command!=="azrem")return 0;
      const request=args.request;requests.push(structuredClone(request));
      if(request.kind==="file_job_current")return null;
      if(request.kind==="bootstrap")return snapshot();
      if(request.kind==="application"){
        if(request.profile_id!==saved.active)throw new Error("profile changed");
        const op=request.operation;if(op.op==="unlock"){if(op.password!==state().phrase)throw new Error("Authentication failed");unlocked[saved.active]=true;}
        else if(op.op==="create"){state().configured=true;state().phrase=op.password;state().preferences=op.preferences;state().session=op.session;state().revision++;unlocked[saved.active]=true;}
        else if(op.op==="lock")unlocked[saved.active]=false;
        else if(op.op==="load_session"){if(!unlocked[saved.active])throw new Error("locked");return {revision:state().revision,session:state().session};}
        else if(op.op==="read_entry")return {revision:state().revision,entry:state().entries.find((entry:any)=>entry.id===op.id)};
        else if(op.op==="export_entry")return {path:op.path};
        else if(op.op==="change_phrase"){if(op.current!==state().phrase)throw new Error("Authentication failed");state().phrase=op.password;state().revision++;}
        else if(["save_session","preferences","put_note","delete_entry","put_file"].includes(op.op)){
          if(state().configured&&!unlocked[saved.active])throw new Error("locked");if(op.expected_revision!==state().revision)throw new Error("stale revision");
          if(op.op==="save_session")state().session=op.session;
          if(op.op==="preferences")state().preferences=op.preferences;
          if(op.op==="put_note"){const id=op.id||"2".repeat(32);const entry={id,name:op.name,kind:"note",content:op.content};const index=state().entries.findIndex((entry:any)=>entry.id===id);if(index<0)state().entries.push(entry);else state().entries[index]=entry;}
          if(op.op==="delete_entry")state().entries=state().entries.filter((entry:any)=>entry.id!==op.id);
          state().revision++;
        }
        persist();return status();
      }
      if(request.kind==="workspace"){
        const op=request.operation;if(op.op==="switch"){unlocked[saved.active]=false;saved.active=op.id;saved.revision++;persist();return snapshot();}
        if(op.op==="interchange"){
          const wire=op.operation;
          if(wire.op==="export_gfp")return {path:wire.path,backup:{name:"Default",created_at:1792022400,openpgp:1,openpgp_private:1,pq:0,pq_private:0,groups:0,categories:0,revocations:0,unavailable_private_parts:0,includes_private:true,digest:"a".repeat(64),application:true}};
          if(wire.op==="inspect_gfp")return {name:"Foreign profile",created_at:1792022400,openpgp:1,openpgp_private:1,pq:0,pq_private:0,groups:0,categories:0,revocations:0,unavailable_private_parts:0,includes_private:true,digest:"b".repeat(64),application:true,ignored_members:["profile/config/unmapped.ini"]};
          if(wire.op==="export_key_package")return {path:wire.path,key_path:wire.key_path};
          if(wire.op==="inspect_key_package")return {digest:"c".repeat(64),keys:[{fingerprint:fp,label:"Inspected Alice",secret:true}]};
          return {...snapshot(),restored_profile:"3".repeat(32)};
        }
        return snapshot();
      }
      if(request.kind==="engines")return {gnupg:{version:"GnuPG test",keys:[],error:""},rpgp:{version:"rPGP",keys:[],rfc9980_algorithms:[30,31,35,36]},extensions:{revision:0,providers:[]}};
      if(request.kind==="text")return {output:"released plaintext",verified:true,fingerprint:fp,verification:{all_valid:true,expected_signer:fp,expected_signer_matches:true,decryption_ok:true,content_released:true,signatures:[]}};
      return snapshot();
    }}});
  });
}
async function createVault(page:Page) {
  await page.locator('[data-page="workspaceProfiles"]').click();await page.locator("#vault-create-password").fill("vault browser test phrase");await page.locator("#vault-create-confirm").fill("vault browser test phrase");await page.locator("#vault-create").click();await expect(page.locator("#vault-lock")).toBeVisible();
}
async function exposeSopDocuments(page:Page){
  await page.addInitScript(()=>{
    const w=window as any,bridge=w.__TAURI_INTERNALS__,original=bridge.invoke,id="a".repeat(32),binding="b".repeat(64);
    const catalog=()=>({gnupg:{version:"test",keys:[],error:""},rpgp:{version:"rPGP fixture",keys:[{fingerprint:"A".repeat(40),label:"Public SOP recipient",secret:false,encrypt:true,sign:true}],rfc9980_algorithms:[30,31,35,36]},extensions:{revision:1,providers:localStorage.getItem("missing-sop")?[]:[{id,binding,name:"Session provider",program:"/usr/bin/sop",arguments:[],enabled:true,version:"test",health:"ready"}]}});
    let task:any=null;
    bridge.invoke=async(command:string,args:any)=>{
      if(command==="azrem"&&args.request.kind==="engines"&&args.request.operation.op==="list")return catalog();
      if(command==="azrem"&&args.request.kind==="extension_task_start"){w.liveRequests.push(args.request);const op=args.request.operation;task={id:41,document_id:op.document_id,provider_id:id,provider_binding:binding,operation:"text",profile_id:"default",state:"running",progress:{stage:"encrypt",input_bytes:1,sent_bytes:1,output_bytes:0,elapsed_ms:10},result:null,error:null};return task;}
      if(command==="azrem"&&args.request.kind==="extension_task_status")return task;
      if(command==="azrem"&&args.request.kind==="extension_task_cancel"){task={...task,state:"cancelled"};return task;}
      return original(command,args);
    };
  });
}
test("SOP session restores an unavailable provider reference without executing or falling back",async({page})=>{
  await mockApplication(page);await exposeSopDocuments(page);await page.goto("/");await createVault(page);await page.locator('[data-page="workspace"]').click();await page.locator("#editor-engine").selectOption("sop:"+"a".repeat(32));await page.locator("#editor-require-pq").uncheck();await page.locator("#input").fill("saved SOP reference");
  await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.filter((r:any)=>r.operation?.op==="save_session").at(-1)?.operation.session.documents[0]?.provider_binding)).toBe("b".repeat(64));
  await page.evaluate(()=>localStorage.setItem("missing-sop","true"));await page.reload();await page.locator("#vault-unlock-password").fill("vault browser test phrase");await page.locator("#vault-unlock").click();
  await expect(page.locator("#editor-engine")).toHaveValue("sop:"+"a".repeat(32));await expect(page.locator("#input")).toHaveValue("saved SOP reference");await expect(page.locator('[data-action="encrypt"]')).toBeDisabled();
  expect(await page.evaluate(()=>(window as any).liveRequests.filter((r:any)=>r.kind==="extension_task_start").length)).toBe(0);
});
test("other documents autosave while a SOP document task is still running",async({page})=>{
  await mockApplication(page);await exposeSopDocuments(page);await page.goto("/");await createVault(page);await page.locator('[data-page="workspace"]').click();await page.locator("#editor-engine").selectOption("sop:"+"a".repeat(32));await page.locator("#editor-require-pq").uncheck();await page.locator(".recipient-check").check();await page.locator("#input").fill("SOP task source");
  await page.locator("#new-document").click();await page.locator("#document-tabs [data-document]").first().click();await page.locator('[data-action="encrypt"]').click();await expect(page.locator("#extension-task-cancel")).toBeVisible();
  await page.locator("#document-tabs [data-document]").last().click();await page.locator("#input").fill("autosaved during external operation");
  await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.filter((r:any)=>r.operation?.op==="save_session").at(-1)?.operation.session.documents.some((d:any)=>d.input==="autosaved during external operation"))).toBe(true);
  await expect(page.locator("#extension-task-cancel")).toBeVisible();await page.locator("#extension-task-cancel").click();
});
test("encrypted sessions restore documents and outputs without reusing cryptographic verdicts",async({page})=>{
  await mockApplication(page);await page.goto("/");await createVault(page);await page.locator('[data-page="workspace"]').click();await page.locator("#input").fill("cipher input");await page.locator('[data-action="decrypt_verify"]').click();await expect(page.locator("#verification-report")).toBeVisible();
  await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.filter((request:any)=>request.kind==="application"&&request.operation.op==="save_session").at(-1)?.operation.session.documents[0]?.output)).toBe("released plaintext");
  const record=await page.evaluate(()=>(window as any).liveRequests.filter((request:any)=>request.kind==="application"&&request.operation.op==="save_session").at(-1).operation.session.documents[0]);expect(record).not.toHaveProperty("verification");expect(record).not.toHaveProperty("password");
  await page.reload();await expect(page.locator("#vault-unlock")).toBeVisible();await expect(page.locator("#input")).toHaveCount(0);await page.locator("#vault-unlock-password").fill("vault browser test phrase");await page.locator("#vault-unlock").click();await expect(page.locator("#input")).toHaveValue("cipher input");await expect(page.locator("#output")).toHaveValue("released plaintext");await expect(page.locator("#verification-report")).toHaveCount(0);await page.locator("#new-document").click();await expect(page.locator("#document-tabs [data-document]")).toHaveCount(2);
});
test("preferences are stored per profile and apply to newly created documents",async({page})=>{
  await mockApplication(page);await page.goto("/");await page.locator('[data-page="workspaceProfiles"]').click();await page.locator("#prefs-language").selectOption("en");await page.locator("#prefs-engine").selectOption("rpgp");await page.locator("#prefs-font").fill("18");await page.locator('#profile-preferences-form button[type="submit"]').click();await expect(page.locator("#language")).toHaveValue("en");
  await page.locator('[data-profile-switch="' + "1".repeat(32) + '"]').click();await expect(page.locator("#language")).toHaveValue("fr");await expect(page.locator("#prefs-engine")).toHaveValue("gnupg");await page.locator('[data-profile-switch="default"]').click();await expect(page.locator("#language")).toHaveValue("en");await page.locator('[data-page="workspace"]').click();await expect(page.locator("#editor-engine")).toHaveValue("rpgp");await expect(page.locator("#input")).toHaveCSS("font-size","18px");
});
test("live vault notes are escaped and removed from the interface on lock",async({page})=>{
  await mockApplication(page);await page.goto("/");await createVault(page);await page.locator("#vault-item-name").fill("Private title");await page.locator("#vault-note-content").fill('<script>private note content</script>');await page.locator("#vault-save-note").click();await expect(page.locator("#vault-export-item")).toBeEnabled();await expect(page.locator("main script")).toHaveCount(0);
  await page.locator("#vault-lock").click();await expect(page.locator("#vault-unlock")).toBeVisible();await expect(page.locator("#vault-note-content")).toHaveCount(0);await expect(page.locator("body")).not.toContainText("private note content");await page.locator("#vault-unlock-password").fill("vault browser test phrase");await page.locator("#vault-unlock").click();await page.locator('[data-vault-read="' + "2".repeat(32) + '"]').click();await expect(page.locator("#vault-note-content")).toHaveValue('<script>private note content</script>');
});
test("lock monitoring stays lightweight and never queues overlapping probes",async({page})=>{
  await mockApplication(page);await page.clock.install();await page.goto("/");await createVault(page);
  await page.evaluate(()=>{
    const bridge=(window as any).__TAURI_INTERNALS__,original=bridge.invoke;
    Object.assign(window,{pendingProbes:[],releaseProbe:null});
    bridge.invoke=async(command:string,args:any)=>{
      if(command==="azrem"&&args.request?.operation?.op==="lock_status"){
        (window as any).pendingProbes.push(args.request);
        return new Promise(resolve=>{(window as any).releaseProbe=()=>resolve({locked:false});});
      }
      return original(command,args);
    };
  });
  await page.clock.runFor(35000);
  expect(await page.evaluate(()=>(window as any).pendingProbes.length)).toBe(1);
  expect(await page.evaluate(()=>(window as any).liveRequests.filter((r:any)=>r.kind==="application"&&r.operation?.op==="status").length)).toBe(0);
  await page.evaluate(()=>(window as any).releaseProbe());await page.clock.runFor(5100);
  expect(await page.evaluate(()=>(window as any).pendingProbes.length)).toBe(2);
  await expect(page.locator("#vault-lock")).toBeVisible();
});
test("native close waits for batch shutdown before Tauri destroys the window",async({page})=>{
  await mockApplication(page);
  await page.addInitScript(()=>{
    const w=window as any,bridge=w.__TAURI_INTERNALS__,original=bridge.invoke;
    const callbacks:Function[]=[],events:Record<string,number>={};
    bridge.metadata={currentWindow:{label:"main"},currentWebview:{label:"main"}};
    bridge.transformCallback=(callback:Function)=>callbacks.push(callback)-1;
    Object.assign(w,{batchRunning:true,destroyedWindows:0,nativeCloseReady:()=>events["tauri://close-requested"]!==undefined,fireNativeClose:()=>callbacks[events["tauri://close-requested"]]({event:"tauri://close-requested",id:1,payload:null})});
    bridge.invoke=async(command:string,args:any)=>{
      if(command==="plugin:event|listen"){events[args.event]=args.handler;return args.handler;}
      if(command==="plugin:window|destroy"){w.destroyedWindows++;return;}
      if(command==="azrem"&&args.request?.kind==="file_job_running")return {running:w.batchRunning};
      return original(command,args);
    };
  });
  await page.goto("/");await expect.poll(()=>page.evaluate(()=>(window as any).nativeCloseReady())).toBe(true);
  await page.evaluate(()=>(window as any).fireNativeClose());
  expect(await page.evaluate(()=>(window as any).destroyedWindows)).toBe(0);
  await page.evaluate(()=>{(window as any).batchRunning=false;});
  await page.evaluate(()=>(window as any).fireNativeClose());
  expect(await page.evaluate(()=>(window as any).destroyedWindows)).toBe(1);
});
test("GFP and KeyPackage exchanges are explicit and bound to inspected digests",async({page})=>{
  await mockApplication(page);await page.goto("/");await page.locator('[data-page="identities"]').click();await page.locator(".mark-key").check();await page.locator('[data-page="workspaceProfiles"]').click();await page.locator("#profile-export-format").selectOption("gfp");await page.locator("#backup-application").check();await page.locator("#backup-password").fill("portable profile phrase");await page.locator("#backup-confirm").fill("portable profile phrase");await page.locator('#backup-form button[type="submit"]').click();
  await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.find((request:any)=>request.operation?.operation?.op==="export_gfp")?.operation.operation)).toMatchObject({include_application:true,path:"/tmp/Default.gfp"});
  await page.locator("#choose-backup").click();await page.locator("#restore-password").fill("source profile phrase");await page.locator("#inspect-backup").click();await expect(page.locator("#backup-preview")).toContainText("Foreign profile");await page.locator("#restore-password").fill("source profile phrase");await page.locator("#restore-vault-password").fill("new imported vault phrase");await page.locator('#restore-profile-form button[type="submit"]').click();
  await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.find((request:any)=>request.operation?.operation?.op==="import_gfp")?.operation.operation)).toMatchObject({expected_digest:"b".repeat(64),vault_password:"new imported vault phrase"});
  await page.locator("#key-package-pin").fill("123456");await page.locator("#key-package-export").click();await expect.poll(()=>page.evaluate(()=>(window as any).liveRequests.find((request:any)=>request.operation?.operation?.op==="export_key_package")?.operation.operation)).toMatchObject({fingerprints:["A".repeat(40)],pin:"123456"});
});
