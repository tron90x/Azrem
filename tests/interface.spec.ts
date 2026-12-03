import { test, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";

test.beforeEach(async ({ page }, info) => {
  if (!info.title.includes("simple view") && !info.title.includes("Post-Quantum mode by default")) {
    await page.addInitScript(() => {
      if (!localStorage.getItem("azrem-view-mode")) localStorage.setItem("azrem-view-mode", "advanced");
      if (!localStorage.getItem("azrem-mode")) localStorage.setItem("azrem-mode", "openpgp");
    });
  }
});

test("fresh startup opens in simple view by default and persists switching to advanced view across reload", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("data-view", "simple");
  await expect(page.locator("nav [data-page]")).toHaveCount(3);
  await expect(page.locator('[data-page="workspace"]')).toBeVisible();
  await expect(page.locator('[data-page="identities"]')).toBeVisible();
  await expect(page.locator('[data-page="keyservers"]')).toBeVisible();
  await expect(page.locator('[data-page="engines"]')).toHaveCount(0);
  await expect(page.locator("#pgp-options")).toHaveCount(0);
  await page.locator('[data-view-mode="advanced"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-view", "advanced");
  await expect(page.locator("nav [data-page]")).toHaveCount(7);
  await page.locator('[data-mode="openpgp"]').click();
  await expect(page.locator("#pgp-options")).toBeVisible();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-view", "advanced");
  await expect(page.locator("nav [data-page]")).toHaveCount(7);
  await page.locator('[data-page="engines"]').click();
  await page.locator('[data-view-mode="simple"]').click();
  await expect(page.locator("html")).toHaveAttribute("data-view", "simple");
  await expect(page.locator("nav [data-page]")).toHaveCount(3);
  await expect(page.locator('[data-page="workspace"]')).toHaveAttribute("aria-current", "page");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-view", "simple");
});

async function mockEngines(page: Page,holdCatalog=false) {
  await page.addInitScript((holdCatalog:boolean) => {
    const requests: Record<string, any>[] = []; let active = "default", revision = 0, checks = 0;
    const nativeKey = (fingerprint: string, label: string, category5 = true) => ({ fingerprint, label, secret: true, encrypt: true, sign: true, valid: true, revoked: false, expired: false, algorithms: [{ id: category5 ? 31 : 30, name: category5 ? "ML-DSA-87+Ed448" : "ML-DSA-65+Ed25519", fingerprint, version: 6 }, { id: category5 ? 36 : 35, name: category5 ? "ML-KEM-1024+X448" : "ML-KEM-768+X25519", fingerprint: "F".repeat(64), version: 6 }] });
    const native: Record<string, Record<string, any>[]> = { default: [nativeKey("A".repeat(64), "Native Default")], work: [nativeKey("C".repeat(64), "Native Work")] };
    const extensions = { revision: 0, providers: [] as Record<string, any>[] };
    const modules={revision:0,modules:[] as Record<string,any>[],publishers:{revision:0,publishers:[] as Record<string,any>[]}};
    const moduleEntry=()=>({manifest:{id:"text-tools",name:"Text <script>tools</script>",version:"1.0",description:"Reference",capabilities:["document_read"],actions:[{id:"transform",label:"Transform",context:"document",requires:["document_read"],allow_apply:true,fields:[{type:"string",id:"prefix",label:"Prefix",default:"",max_length:128},{type:"boolean",id:"numbered",label:"Numbered",default:false},{type:"integer",id:"limit",label:"Limit",default:10,min:1,max:100},{type:"enum",id:"case",label:"Case",default:"upper",options:[{value:"upper",label:"Upper"},{value:"lower",label:"Lower"}]}]}]},binding:"d".repeat(64),health:"ready",enabled:false,grants:[],timeout_seconds:120,identity:{manifest:{sha256:"e".repeat(64)}}});
    const packagePreview=()=>{const release=(window as any).moduleRelease||1;return {package_sha256:String(release).repeat(64),publisher_key:"fixture-public-key",publisher_fingerprint:"f".repeat(64),module_id:"text-tools",module_version:release===1?"1.0.0":"1.1.0",release,manifest:{name:"Signed <script>fixture</script>",capabilities:["document_read","network"]},files:[{path:"module.json",bytes:100,sha256:"e".repeat(64),executable:false}]};};
    const gpgKeys = [{ fingerprint: "9".repeat(40), label: "GnuPG identity", secret: true, encrypt: true, sign: true }];
    const snapshot = () => ({ openpgp: gpgKeys, pq: [], unlocked: null, gpg_version: "GnuPG 2.4.4", engine_error: "", workspace: { base_directory: "/tmp/engines", active_id: active, portable: false, revision, profiles: [{ id: "default", name: "Default", directory: "/tmp/engines", external: false, available: true }, { id: "2".repeat(32), name: "Work", directory: "/tmp/engines/work", external: false, available: true }] } });
    const catalog = () => structuredClone({ gnupg: { version: "GnuPG 2.4.4", keys: gpgKeys, error: "" }, rpgp: { version: "rPGP 0.21.0 / RFC 9980", keys: native[active === "default" ? "default" : "work"], rfc9980_algorithms: [30,31,35,36] }, extensions,modules });
    const report = (valid: boolean, fingerprint: string) => ({ all_valid: valid, expected_signer: fingerprint, expected_signer_matches: valid, decryption_ok: true, content_released: valid, signatures: [{ status: valid ? "valid" : "invalid", key_id: fingerprint.slice(-16), fingerprint, primary_fingerprint: fingerprint, identity: "Composite signer", created_at: 1792022400, expires_at: null, public_key_algorithm: 30, hash_algorithm: 12, trust: "undefined", key_expired: false, key_revoked: false, signature_expired: false }] });
    const perform=(op:Record<string,any>)=>{
      if(op.op==="module"){
        const request=op.operation;
        if(request.op==="inspect_package")return {package_preview:packagePreview()};
        if(request.op==="publisher"){let publisher=modules.publishers.publishers.find(p=>p.fingerprint===request.fingerprint);if(!publisher){publisher={key:request.key,fingerprint:request.fingerprint,generation:0};modules.publishers.publishers.push(publisher);}Object.assign(publisher,{label:request.label,enabled:request.enabled,generation:publisher.generation+1});modules.publishers.revision++;for(const entry of modules.modules)if(entry.installation)Object.assign(entry,{health:"publisher_revoked",enabled:false,grants:[]});return catalog();}
        if(request.op==="install_package"){const preview=packagePreview(),old=modules.modules[0]?.installation;const entry:Record<string,any>=moduleEntry();entry.manifest.version=preview.module_version;entry.manifest.capabilities=["document_read","network"];Object.assign(entry,{isolation:"bubblewrap",installation:{current:{package_sha256:preview.package_sha256,publisher:preview.publisher_fingerprint,sequence:preview.release,version:preview.module_version},previous:old?[old.current,...old.previous]:[],highest_release:preview.release,publisher_generation:modules.publishers.publishers[0].generation}});modules.modules=[entry];}
        if(request.op==="rollback"){const entry=modules.modules[0],previous=entry.installation.previous.shift();entry.installation.previous.push(entry.installation.current);entry.installation.current=previous;entry.manifest.version=previous.version;Object.assign(entry,{enabled:false,grants:[]});}
        if(request.op==="cleanup")return catalog();
        if(request.op==="register")modules.modules.push({...moduleEntry(),isolation:"bubblewrap"});
        if(request.op==="configure")Object.assign(modules.modules[0],{enabled:request.enabled,grants:request.grants,timeout_seconds:request.timeout_seconds});
        if(request.op==="recheck")Object.assign(modules.modules[0],{enabled:false,grants:[],health:"ready"});
        if(request.op==="remove")modules.modules=[];
        if(request.op==="invoke")return {module_id:request.id,binding:request.binding,module_result:{target:{profile_id:request.profile_id,document_id:request.document.id,input_sha256:(window as any).moduleDigest},output:{panels:[{type:"text",title:"<b>Module result</b>",text:"<script>window.moduleExecuted=true</script>",apply_input:true},{type:"table",title:"Table",columns:["<img src=x>"],rows:[["<b>cell</b>"]]}]}}};
        modules.revision++;return catalog();
      }
      if (op.op === "generate") { native[active === "default" ? "default" : "work"].push(nativeKey("B".repeat(64), op.uid, false)); return { ...catalog(), generated: "B".repeat(64) }; }
      if (op.op === "register") { extensions.providers.push({ id: "1".repeat(32), name: op.name, program: op.program, arguments: op.arguments, enabled: false, version: "SOP <script>version</script>",health:"ready",binding:"c".repeat(64),identity:{executable:{sha256:"a".repeat(64)},arguments_sha256:"b".repeat(64)},capabilities:{encrypt:"detected",verify:"detected"},timeout_seconds:120 }); extensions.revision++; return catalog(); }
      if (op.op === "enable") { extensions.providers[0].enabled = op.enabled; extensions.revision++; return catalog(); }
      if (op.op === "remove") { extensions.providers = []; extensions.revision++; return catalog(); }
      if (op.op === "recheck") {Object.assign(extensions.providers[0],{enabled:false,health:"ready",diagnostic:null,private_access:null,capabilities:{encrypt:"detected",verify:"detected",sign:"detected",decrypt:"detected"}});extensions.revision++;return catalog();}
      if (op.op === "private_access") {extensions.providers[0].private_access=op.keys.length?{binding:op.binding,keys:op.keys}:null;extensions.revision++;return catalog();}
      if (op.op === "diagnose") {Object.assign(extensions.providers[0],{diagnostic:{checked_at:1792022400,encrypt:true,verify:true,rejects_tampering:true,suite:"Classical v4 diagnostic"},capabilities:{encrypt:"verified",verify:"verified"}});extensions.revision++;return catalog();}
      if (op.op === "timeout") {extensions.providers[0].timeout_seconds=op.seconds;extensions.revision++;return catalog();}
      if (op.op === "export_diagnostic")return {path:op.path};
      if (op.op === "text") {
        if (op.settings.action === "decrypt_verify") { if (++checks > 2) throw new Error("PQ policy rejected classical recipient"); const valid = checks === 1; return { output: valid ? "authenticated composite plaintext" : "", verification: report(valid, op.settings.expected), pq: valid }; }
        if (op.settings.action === "sign") return { output: "mock detached signature", verification: null, pq: true };
        if (op.settings.action === "verify") { const valid = op.input === "signed text" && op.signature === "mock detached signature"; return { output: "", verification: report(valid, op.settings.expected), pq: valid&&op.settings.engine==="rpgp" }; }
        return { output: "-----BEGIN PGP MESSAGE-----\ncomposite ciphertext\n-----END PGP MESSAGE-----", verification: null, pq: op.settings.engine === "rpgp" };
      }
      return catalog();
    };
    let task:any=null,pending:Record<string,any>|null=null;
    const finish=()=>{if(!task||!pending)return;try{if((window as any).nextExtensionError){const error=(window as any).nextExtensionError;(window as any).nextExtensionError=null;throw new Error(error);}task.result=perform(pending);task.state="completed";}catch(error){task.state="failed";task.error=String(error);}pending=null;};
    Object.assign(window,{engineRegistry:extensions,holdExtensionTask:false,finishExtensionTask:finish});
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: { invoke: async (command: string, args: Record<string, any>) => {
      if (command === "plugin:dialog|open") return "/usr/bin/python3";
      if (command === "plugin:dialog|save") return "/tmp/key.asc";
      if (!args.request) return;
      const request = args.request; requests.push(structuredClone(request));
      if(request.kind==="extension_task_current")return task;
      if(request.kind==="extension_task_start"){pending=request.operation;task={id:(task?.id||0)+1,profile_id:active,document_id:request.operation.document_id??null,provider_id:request.operation.settings?.engine||request.operation.id||null,provider_binding:request.operation.settings?.provider_binding||null,operation:request.operation.op,state:"running",workspace:snapshot().workspace,progress:{stage:"probe_version",input_bytes:0,sent_bytes:0,output_bytes:0,elapsed_ms:1},result:null,error:null};if(!(window as any).holdExtensionTask)finish();return structuredClone(task);}
      if(request.kind==="extension_task_status")return structuredClone(task);
      if(request.kind==="extension_task_cancel"){task.state="cancelled";task.result=null;pending=null;return structuredClone(task);}
      if (request.kind === "file_job_current") return null;
      if (request.kind === "text" && request.im) return { output: request.action === "decrypt_verify" ? "IM plaintext" : "4GpgFrontendIMtoken", verified: request.action === "decrypt_verify", fingerprint: request.signer };
      if (request.kind === "workspace") { if (request.operation.op === "switch") { active = request.operation.id; revision++; } return snapshot(); }
       if (request.kind !== "engines") return snapshot();
       if(request.operation.op==="list"&&holdCatalog)return await new Promise(resolve=>{(window as any).releaseInitialCatalog=()=>{holdCatalog=false;resolve(catalog());};});
       return perform(request.operation);
    } } });
  },holdCatalog);
}

test("editor waits for the initial engine catalog before accepting input",async({page})=>{
  await mockEngines(page,true);await page.goto("/");
  await expect.poll(()=>page.evaluate(()=>typeof(window as any).releaseInitialCatalog)).toBe("function");
  await expect(page.locator("#input")).toBeDisabled();await expect(page.locator('[data-page="engines"]')).toBeDisabled();
  await page.evaluate(()=>{(window as any).releaseInitialCatalog();});await expect(page.locator("#input")).toBeEnabled();
  await page.locator("#input").fill("text after catalog initialization");await page.locator('[data-page="engines"]').click();await page.locator('[data-page="workspace"]').click();await expect(page.locator("#input")).toHaveValue("text after catalog initialization");
});

async function prepareApplicationModule(page:Page){
  await mockEngines(page);await page.goto("/");await page.locator("#input").fill("module source");
  await page.evaluate(async()=>{(window as any).moduleDigest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode("module source"))),b=>b.toString(16).padStart(2,"0")).join("");});
  await page.locator('[data-page="engines"]').click();await page.locator("#module-register").click();
  await expect(page.locator('[data-module-run]')).toBeDisabled();await page.locator('[data-module-enable]').click();await expect(page.locator('[data-module-run]')).toBeDisabled();
  await page.locator('[data-module-grant="document_read"]').check();await page.locator('[data-module-save]').click();await expect(page.locator('[data-module-run]')).toBeEnabled();
}
test("application module forms and panels escape content and apply only explicitly to their target",async({page})=>{
  await prepareApplicationModule(page);
  await page.getByLabel("Prefix",{exact:true}).fill("> ");await page.getByLabel("Numbered",{exact:true}).check();await page.getByLabel("Limit",{exact:true}).fill("3");await page.getByLabel("Case",{exact:true}).selectOption("lower");
  await page.locator('[data-module-run]').click();await expect(page.locator("#module-result")).toBeVisible();
  await expect(page.locator("#application-modules script,#application-modules img,#module-result b")).toHaveCount(0);await expect(page.locator("#module-result")).toContainText("<script>window.moduleExecuted=true</script>");
  await expect.poll(()=>page.evaluate(()=>(window as any).requests.find((r:any)=>r.operation?.operation?.op==="invoke")?.operation.operation)).toMatchObject({parameters:{prefix:"> ",numbered:true,limit:3,case:"lower"},document:{text:"module source"},profile_id:"default"});
  await page.locator('[data-page="workspace"]').click();await expect(page.locator("#input")).toHaveValue("module source");await page.locator('[data-page="engines"]').click();await page.locator('[data-module-apply]').click();
  await page.locator('[data-page="workspace"]').click();await expect(page.locator("#input")).toHaveValue("<script>window.moduleExecuted=true</script>");await expect(page.locator("#verification-report")).toHaveCount(0);expect(await page.evaluate(()=>(window as any).moduleExecuted)).toBeUndefined();
});
test("application module late result refuses an edited target and recheck revokes grants",async({page})=>{
  await prepareApplicationModule(page);await page.evaluate(()=>{(window as any).holdExtensionTask=true;});await page.locator('[data-module-run]').click();
  await page.evaluate(()=>{(window as any).finishExtensionTask();});await expect(page.locator('[data-module-apply]')).toBeVisible();
  await page.locator('[data-page="workspace"]').click();await page.locator("#input").fill("edited during module task");
  await page.locator('[data-page="engines"]').click();await page.locator('[data-module-apply]').click();await expect(page.locator("#status")).toContainText("document ou le profil a changé");
  await page.locator('[data-page="workspace"]').click();await expect(page.locator("#input")).toHaveValue("edited during module task");await page.locator('[data-page="engines"]').click();await page.evaluate(()=>{(window as any).holdExtensionTask=false;});await page.locator('[data-module-recheck]').click();await expect(page.locator('[data-module-grant]')).not.toBeChecked();await expect(page.locator('[data-module-run]')).toBeDisabled();
});

test("signed module packages require explicit publisher trust and reset permissions on update and rollback",async({page})=>{
  await mockEngines(page);await page.goto("/");await page.locator('[data-page="engines"]').click();await page.locator("#module-package-browse").click();await expect(page.locator("#module-package-preview")).toBeVisible();
  await expect(page.locator("#module-package-preview script")).toHaveCount(0);await expect(page.locator("#module-package-install")).toBeDisabled();
  await page.locator("#module-publisher-label").fill("Development fixture");await page.locator("#module-publisher-trust").click();await expect(page.locator("#module-package-install")).toBeEnabled();await page.locator("#module-package-install").click();
  await expect(page.locator('[data-module-card]')).toContainText("1.0.0");await expect(page.locator('[data-module-card]')).toContainText("Bubblewrap");await expect(page.locator('[data-module-isolation]')).toHaveCount(0);await expect(page.locator('[data-module-run]')).toBeDisabled();await expect(page.locator('[data-module-grant="network"]')).not.toBeChecked();
  await page.locator('[data-module-enable]').click();await page.locator('[data-module-grant="document_read"]').check();await page.locator('[data-module-save]').click();await expect(page.locator('[data-module-run]')).toBeEnabled();
  await page.evaluate(()=>{(window as any).moduleRelease=2;});await page.locator("#module-package-browse").click();await expect(page.locator("#module-package-preview")).toContainText("1.1.0");await page.locator("#module-package-install").click();await expect(page.locator('[data-module-card]')).toContainText("1.1.0");await expect(page.locator('[data-module-grant="document_read"]')).not.toBeChecked();await expect(page.locator('[data-module-run]')).toBeDisabled();
  await page.locator('[data-module-rollback]').click();await expect(page.locator('[data-module-card]')).toContainText("1.0.0");await expect(page.locator('[data-module-run]')).toBeDisabled();await page.locator('[data-publisher-toggle]').click();await expect(page.locator('[data-module-card]')).toContainText("publisher_revoked");
  await expect.poll(()=>page.evaluate(()=>(window as any).requests.filter((r:any)=>r.operation?.operation?.op==="install_package").map((r:any)=>r.operation.operation.expected_digest))).toEqual(["1".repeat(64),"2".repeat(64)]);
});
test("failed signed package inspection removes the previous preview and cannot install stale content",async({page})=>{
  await mockEngines(page);await page.goto("/");await page.locator('[data-page="engines"]').click();await page.locator("#module-package-browse").click();await expect(page.locator("#module-package-preview")).toBeVisible();
  await page.evaluate(()=>{(window as any).nextExtensionError="module API: invalid_package_signature";});await page.locator("#module-package-browse").click();await expect(page.locator("#module-package-preview")).toHaveCount(0);await expect(page.locator("#module-package-install")).toHaveCount(0);await expect(page.locator("#status")).toContainText("invalid_package_signature");
  expect(await page.evaluate(()=>(window as any).requests.some((r:any)=>r.operation?.operation?.op==="install_package"))).toBe(false);
});

test("editor keeps engine, PQ policy and key selections per tab and routes GnuPG explicitly", async ({ page }) => {
  await mockEngines(page); await page.goto("/");
  const fp = "A".repeat(64), gpg = "9".repeat(40);
  await expect(page.locator("#editor-engine")).toHaveValue("gnupg");
  await page.locator("#input").fill("retained text");
  await page.locator("#editor-engine").selectOption("rpgp");
  await expect(page.locator(".header-label")).toHaveText("rPGP / RFC 9980");
  await expect(page.locator("#editor-require-pq")).toBeChecked();
  await expect(page.locator(`.recipient-check[value="${gpg}"]`)).toHaveCount(0);
  await expect(page.locator("#tab-files")).toBeDisabled();
  await expect(page.locator('[data-action="encrypt_symmetric"]')).toHaveCount(0);
  await expect(page.locator(".group-check")).toHaveCount(0);
  await expect(page.locator("#signature-mode")).toHaveCount(0);
  await page.locator(".recipient-check").check(); await page.locator("#signer").selectOption(fp);
  await page.locator("#editor-private-key").selectOption(fp); await page.locator("#editor-require-pq").uncheck();
  await page.locator('[data-page="identities"]').click(); await page.locator("#trust-filter").selectOption("f");
  await page.locator('[data-page="workspace"]').click();
  await expect(page.locator(".recipient-check")).toBeChecked();
  await page.locator("#new-document").click();
  await expect(page.locator("#editor-engine")).toHaveValue("gnupg");
  await expect(page.locator(".recipient-check")).not.toBeChecked();
  await expect(page.locator(".recipient-check")).toHaveValue(gpg);
  await page.locator("#input").fill("GnuPG text"); await page.locator(".recipient-check").check();
  await page.locator('[data-action="encrypt"]').click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((r: any) => r.kind === "text"))).toMatchObject({ mode: "openpgp", action: "encrypt", recipients: [gpg], input: "GnuPG text" });
  await page.locator("#document-tabs [data-document]").first().click();
  await expect(page.locator("#input")).toHaveValue("retained text");
  await expect(page.locator("#editor-engine")).toHaveValue("rpgp");
  await expect(page.locator(".recipient-check")).toBeChecked();
  await expect(page.locator("#editor-private-key")).toHaveValue(fp);
  await expect(page.locator("#editor-require-pq")).not.toBeChecked();
  await page.locator("#duplicate-document").click();
  await expect(page.locator("#editor-engine")).toHaveValue("rpgp");
  await expect(page.locator(".recipient-check")).toBeChecked();
  await page.locator('[data-action="encrypt"]').click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((r: any) => r.operation?.op === "text")?.operation.settings)).toMatchObject({ engine: "rpgp", require_pq: false, recipients: [fp] });
  await page.locator("#editor-engine").selectOption("gnupg");
  await expect(page.locator("#input")).toHaveValue("retained text");
  await expect(page.locator("#output")).toHaveValue("");
  await expect(page.locator("#signer")).toHaveValue("");
  await expect(page.locator(".recipient-check")).not.toBeChecked();
  await expect(page.locator("#editor-pq-status")).toHaveCount(0);
});

test("editor signs and verifies with native policy and invalidates reports after edits", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator("#editor-engine").selectOption("rpgp");
  const fp = "A".repeat(64);
  await page.locator("#signer").selectOption(fp); await page.locator("#input").fill("signed text");
  await page.locator("#operation-password").fill("native private phrase"); await page.locator('[data-action="sign"]').click();
  await expect(page.locator("#signature")).toHaveValue("mock detached signature");
  await expect(page.locator("#operation-password")).toHaveValue("");
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((r: any) => r.operation?.settings?.action === "sign")?.operation)).toMatchObject({ password: "native private phrase", settings: { private_key: fp, require_pq: true, armor: true } });
  await page.locator('[data-action="verify"]').click();
  await expect(page.locator("#verification-report")).toContainText("Signature valide");
  await expect(page.locator("#editor-pq-status")).toContainText("satisfait");
  await page.locator("#editor-require-pq").uncheck();
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#editor-pq-status")).toHaveCount(0);
  await page.locator("#editor-require-pq").check();
  await page.locator('[data-action="verify"]').click();
  await page.locator("#signer").selectOption("");
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await page.locator("#signer").selectOption(fp); await page.locator('[data-action="verify"]').click();
  await page.locator("#input").fill("tampered text");
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#editor-pq-status")).toHaveCount(0);
  await page.locator('[data-action="verify"]').click();
  await expect(page.locator("#verification-report")).toContainText("Signature incorrecte");
  await page.locator("#clear").click();
  await expect(page.locator("#editor-pq-status")).toHaveCount(0);
  await expect(page.locator("#verification-report")).toHaveCount(0);
});

test("native editor clears previous plaintext on failed verification or PQ rejection", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator("#editor-engine").selectOption("rpgp");
  const fp = "A".repeat(64); await page.locator(".recipient-check").check();
  await page.locator("#signer").selectOption(fp); await page.locator("#input").fill("plaintext");
  await page.locator("#operation-password").fill("sign phrase"); await page.locator('[data-action="encrypt_sign"]').click();
  await expect(page.locator("#output")).toHaveValue(/BEGIN PGP MESSAGE/); await page.locator("#use-output").click();
  await page.locator('[data-action="decrypt_verify"]').click();
  await expect(page.locator("#status")).toContainText("privée");
  await page.locator("#editor-private-key").selectOption(fp);
  await page.locator("#operation-password").fill("decrypt phrase"); await page.locator('[data-action="decrypt_verify"]').click();
  await expect(page.locator("#output")).toHaveValue("authenticated composite plaintext");
  await page.locator("#new-document").click(); await page.locator("#document-tabs [data-document]").first().click();
  await expect(page.locator("#output")).toHaveValue("authenticated composite plaintext");
  await page.locator('[data-action="decrypt_verify"]').click();
  await expect(page.locator("#output")).toHaveValue("");
  await expect(page.locator("#verification-report")).toContainText("Signature incorrecte");
  await page.locator('[data-action="decrypt_verify"]').click();
  await expect(page.locator("#output")).toHaveValue("");
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#status")).toContainText("PQ policy rejected");
});

test("profile change clears native editor documents and key catalog", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator("#editor-engine").selectOption("rpgp");
  await page.locator("#input").fill("profile private text"); await page.locator(".recipient-check").check();
  await page.locator('[data-page="workspaceProfiles"]').click(); page.once("dialog", dialog => dialog.accept()); await page.locator("[data-profile-switch]").last().click();
  await page.locator('[data-page="workspace"]').click();
  await expect(page.locator("#input")).toHaveValue(""); await expect(page.locator("#editor-engine")).toHaveValue("gnupg");
  await page.locator("#editor-engine").selectOption("rpgp");
  await expect(page.locator(".recipient-check")).toHaveValue("C".repeat(64));
  await expect(page.locator(".recipient-check")).not.toBeChecked();
  await expect(page.locator("#signer")).toHaveValue("");
});

test("rPGP studio submits composite suites and withholds a previously released plaintext after failed verification", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator('[data-page="engines"]').click();
  await expect(page.locator("#engine-require-pq")).toBeChecked();
  await expect(page.locator(".metadata-card").first()).toContainText("ML-DSA-87+Ed448");
  await page.locator("#engine-uid").fill("Aɣurzil <pq@example.invalid>"); await page.locator("#engine-generation").selectOption("rfc9980-cat3");
  await page.locator("#engine-password").fill("native generation passphrase"); await page.locator("#engine-confirm").fill("native generation passphrase"); await page.locator("#engine-generate").click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "generate")?.operation)).toMatchObject({ profile: "rfc9980-cat3", uid: "Aɣurzil <pq@example.invalid>", password: "native generation passphrase" });
  await expect(page.locator("#engine-password")).toHaveValue("");
  const fp = "B".repeat(64); await page.locator(`.engine-recipient[value="${fp}"]`).check(); await page.locator("#engine-identity").selectOption(fp); await page.locator("#engine-expected").selectOption(fp);
  await page.locator("#engine-input").fill("original composite message"); await page.locator("#engine-password").fill("native generation passphrase"); await page.locator('[data-engine-action="encrypt_sign"]').click();
  await expect(page.locator("#engine-output")).toHaveValue(/BEGIN PGP MESSAGE/);
  await page.locator("#engine-use-output").click(); await page.locator("#engine-password").fill("native generation passphrase"); await page.locator('[data-engine-action="decrypt_verify"]').click();
  await expect(page.locator("#engine-output")).toHaveValue("authenticated composite plaintext"); await expect(page.locator("#engine-verification")).toContainText("Signature valide");
  await page.locator('[data-engine-action="decrypt_verify"]').click(); await expect(page.locator("#engine-output")).toHaveValue(""); await expect(page.locator("#engine-verification")).toContainText("Signature incorrecte");
  await page.locator("#language").selectOption("en"); await expect(page.getByRole("heading", { level: 1 })).toHaveText("OpenPGP, PQ composites and engines");
});

test("SOP extensions are explicitly probed, registered disabled and restricted to public operations", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator('[data-page="engines"]').click();
  await page.locator("#extension-name").fill("Example <script>provider</script>"); await page.locator("#extension-browse").click(); await page.locator("#extension-args").fill("not JSON"); await page.locator("#extension-register").click();
  await expect(page.locator("#status")).toContainText("tableau JSON");
  await page.locator("#extension-args").fill('["/tmp/provider.py"]'); await page.locator("#extension-register").click();
  const id = "1".repeat(32); await expect(page.locator(`#engine-select option[value="${id}"]`)).toBeDisabled();
  await expect(page.locator("main script")).toHaveCount(0);
  await page.locator("[data-extension-enable]").click(); await page.locator("#engine-select").selectOption(id);
  await expect(page.locator('[data-engine-action="sign"]')).toHaveCount(0); await expect(page.locator("#engine-identity")).toHaveCount(0);
  await expect(page.locator("main")).toContainText("jamais de clés privées"); await expect(page.locator("#engine-require-pq")).toBeChecked();
  await page.locator("#engine-require-pq").uncheck(); await page.locator(".engine-recipient").first().check(); await page.locator("#engine-input").fill("public-provider encryption input"); await page.locator('[data-engine-action="encrypt"]').click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "text")?.operation.settings)).toMatchObject({ engine: id, action: "encrypt", private_key: "", require_pq: false });
  await page.locator("[data-extension-remove]").click(); await expect(page.locator("[data-extension-enable]")).toHaveCount(0);
});

async function registerSopFixture(page:Page){
  await mockEngines(page);await page.goto("/");await page.locator('[data-page="engines"]').click();
  await page.locator("#extension-name").fill("Diagnostic fixture");await page.locator("#extension-browse").click();await page.locator("#extension-args").fill('["/tmp/provider.py"]');await page.locator("#extension-register").click();
  await expect(page.locator("[data-extension-diagnose]")).toBeEnabled();
}
test("SOP provider evidence distinguishes announced, detected and locally verified capabilities",async({page})=>{
  await registerSopFixture(page);
  const card=page.locator("[data-extension-diagnose]").locator("xpath=ancestor::article");
  await expect(card).toContainText("Version annoncée");await expect(card).toContainText("Détectée par sonde");
  await page.locator("[data-extension-diagnose]").click();await expect(card).toContainText("Validée par essai classique local");await expect(page.locator("[data-extension-enable]")).toHaveText("Activer");
  await page.locator("[data-extension-timeout]").fill("45");await page.locator("[data-extension-timeout-save]").click();
  await expect.poll(()=>page.evaluate(()=>(window as any).requests.find((r:any)=>r.operation?.op==="timeout")?.operation.seconds)).toBe(45);
  await page.locator("[data-extension-report]").click();
  const exported=await page.evaluate(()=>(window as any).requests.find((r:any)=>r.operation?.op==="export_diagnostic")?.operation);
  expect(exported).toMatchObject({id:"1".repeat(32),path:"/tmp/key.asc"});expect(exported).not.toHaveProperty("input");expect(exported).not.toHaveProperty("password");
  await page.evaluate(()=>{(window as any).engineRegistry.providers[0].health="changed";});await page.locator("#refresh-engines").click();
  await expect(card).toContainText("modifiés");await expect(page.locator("[data-extension-enable]")).toBeDisabled();
  await page.locator("[data-extension-recheck]").click();await expect(page.locator("[data-extension-enable]")).toBeEnabled();await expect(card).toContainText("Détectée par sonde");
});
test("slow SOP tasks keep navigation responsive, preserve fields and cancel without publishing",async({page})=>{
  await registerSopFixture(page);await page.locator("#engine-input").fill("retained studio document");
  await page.locator("#extension-name").fill("unfinished provider form");await page.evaluate(()=>{(window as any).holdExtensionTask=true;});
  await page.locator("[data-extension-diagnose]").click();await expect(page.locator("#extension-task-cancel")).toBeEnabled();
  await page.locator('[data-page="roadmap"]').click();await expect(page.locator("#extension-task-cancel")).toBeVisible();
  await page.locator('[data-page="engines"]').click();await expect(page.locator("#engine-input")).toHaveValue("retained studio document");await expect(page.locator("#engine-input")).toBeDisabled();
  await page.locator("#extension-task-cancel").click();await expect(page.locator("#extension-task")).toContainText("Annulée");await expect(page.locator("#engine-input")).toBeEnabled();
  await expect(page.locator("#extension-name")).toHaveValue("unfinished provider form");await expect(page.locator("#engine-output")).toHaveValue("");
  expect(await page.evaluate(()=>(window as any).engineRegistry.providers[0].diagnostic)).toBeUndefined();
});
test("a failed external operation clears the previous result and never gains a PQ verdict",async({page})=>{
  await registerSopFixture(page);await page.locator("[data-extension-enable]").click();await page.locator("#engine-select").selectOption("1".repeat(32));
  await page.locator("#engine-require-pq").uncheck();await page.locator(".engine-recipient").first().check();await page.locator("#engine-input").fill("public operation input");
  await page.locator('[data-engine-action="encrypt"]').click();await expect(page.locator("#engine-output")).toHaveValue(/PGP MESSAGE/);
  await page.evaluate(()=>{(window as any).nextExtensionError="provider timeout";});await page.locator('[data-engine-action="encrypt"]').click();
  await expect(page.locator("#extension-task")).toContainText("provider timeout");await expect(page.locator("#engine-output")).toHaveValue("");await expect(page.locator("#engine-pq-status")).toHaveCount(0);
});
test("reattaching an external task attributes its result to the original provider without restarting it",async({page})=>{
  await mockEngines(page);
  await page.addInitScript(()=>{
    const w=window as any,id="1".repeat(32),bridge=w.__TAURI_INTERNALS__,original=bridge.invoke;
    w.engineRegistry.providers.push({id,name:"Recovered provider",program:"/usr/bin/sop",arguments:[],enabled:true,version:"fixture",health:"ready"});
    let recovered=false;
    const task={id:42,profile_id:"default",provider_id:id,operation:"text",state:"running",progress:{stage:"encrypt",input_bytes:10,sent_bytes:10,output_bytes:20,elapsed_ms:300},result:null,error:null};
    bridge.invoke=async(command:string,args:any)=>{
      if(command==="azrem"&&args.request.kind==="extension_task_current"){if(recovered)return null;recovered=true;return task;}
      if(command==="azrem"&&args.request.kind==="extension_task_status")return {...task,state:"completed",result:{output:"recovered external ciphertext",verification:null,pq:false}};
      return original(command,args);
    };
  });
  await page.goto("/");await expect(page.locator("#engine-output")).toHaveValue("recovered external ciphertext");
  await expect(page.locator("#engine-select")).toHaveValue("1".repeat(32));await expect(page.locator("#engine-pq-status")).toContainText("non attestée");
  expect(await page.evaluate(()=>(window as any).requests.filter((r:any)=>r.kind==="extension_task_start").length)).toBe(0);
});

async function selectDocumentProvider(page:Page){
  await registerSopFixture(page);await page.locator("[data-extension-enable]").click();await page.locator('[data-page="workspace"]').click();await page.locator("#editor-engine").selectOption("sop:"+"1".repeat(32));await page.locator("#editor-require-pq").uncheck();await page.locator(".recipient-check").first().check();
}
test("SOP document tasks keep results and edits isolated while switching tabs",async({page})=>{
  await selectDocumentProvider(page);await page.locator("#input").fill("SOP document input");
  await page.locator("#new-document").click();await page.locator("#input").fill("other document");await page.locator("#document-tabs [data-document]").first().click();
  await page.evaluate(()=>{(window as any).holdExtensionTask=true;});await page.locator('[data-action="encrypt"]').click();await expect(page.locator("#input")).toBeDisabled();
  await page.locator("#document-tabs [data-document]").last().click();await expect(page.locator("#input")).toBeEnabled();await page.locator("#input").fill("edited while SOP works");await expect(page.locator("#editor-engine")).toHaveValue("gnupg");
  await page.evaluate(()=>(window as any).finishExtensionTask());await expect(page.locator("#extension-task")).toContainText("Terminée");await expect(page.locator("#output")).toHaveValue("");await expect(page.locator("#input")).toHaveValue("edited while SOP works");
  await page.locator("#document-tabs [data-document]").first().click();await expect(page.locator("#output")).toHaveValue(/PGP MESSAGE/);await expect(page.locator("#input")).toHaveValue("SOP document input");await expect(page.locator("#editor-engine")).toHaveValue("sop:"+"1".repeat(32));await expect(page.locator('[data-action="sign"]')).toHaveCount(0);await expect(page.locator("#operation-password")).toHaveCount(0);
  const request=await page.evaluate(()=>(window as any).requests.find((r:any)=>r.kind==="extension_task_start"&&r.operation.document_id!=null));expect(request.operation.settings).toMatchObject({engine:"1".repeat(32),provider_binding:"c".repeat(64),private_key:"",require_pq:false});
});
test("a changed document provider never falls back and needs explicit version binding",async({page})=>{
  await selectDocumentProvider(page);await page.locator("#input").fill("retained input");await page.evaluate(()=>{(window as any).engineRegistry.providers[0].binding="d".repeat(64);});await page.locator("#editor-refresh-engines").click();
  await expect(page.locator("#editor-engine")).toHaveValue("sop:"+"1".repeat(32));await expect(page.locator('[data-action="encrypt"]')).toBeDisabled();await expect(page.locator("#input")).toHaveValue("retained input");await page.locator("#editor-provider-bind").click();await expect(page.locator('[data-action="encrypt"]')).toBeEnabled();
  await page.evaluate(()=>{(window as any).engineRegistry.providers=[];});await page.locator("#editor-refresh-engines").click();await expect(page.locator("#editor-engine")).toHaveValue("sop:"+"1".repeat(32));await expect(page.locator('[data-action="encrypt"]')).toBeDisabled();
});
test("SOP document verification invalidates its report after edits and never asserts PQ",async({page})=>{
  await selectDocumentProvider(page);await page.locator("#input").fill("signed text");await page.locator("#signature").fill("mock detached signature");await page.locator("#signer").selectOption("A".repeat(64));await page.locator('[data-action="verify"]').click();
  await expect(page.locator("#verification-report")).toContainText("Signature valide");await expect(page.locator("#editor-pq-status")).toContainText("non attestée");
  await page.locator("#input").fill("altered input");await expect(page.locator("#verification-report")).toHaveCount(0);await page.locator('[data-action="verify"]').click();await expect(page.locator("#verification-report")).toContainText("Signature incorrecte");
});
test("SOP document file batches carry provider identity and use streaming job IPC",async({page})=>{
  await selectDocumentProvider(page);
  await page.evaluate(()=>{
    const w=window as any,bridge=w.__TAURI_INTERNALS__,original=bridge.invoke;let job:any=null;
    bridge.invoke=async(command:string,args:any)=>{
      if(command==="plugin:dialog|open")return args.options.directory?"/tmp/sop-output":["/tmp/large.bin","/tmp/small.bin"];
      if(command==="azrem"&&args.request.kind==="file_job_start"){
        w.requests.push(args.request);job={id:77,engine:"sop:"+"1".repeat(32),provider_binding:"c".repeat(64),mode:"openpgp",task:"crypto",action:"encrypt",state:"running",total_bytes:40*1024*1024,processed_bytes:0,files:args.request.batch.files.map((f:any)=>({...f,state:"running",progress:{input_bytes:0,total_bytes:20*1024*1024,output_bytes:0,phase:"processing"},outcome:null,error:null}))};return job;
      }
      if(command==="azrem"&&args.request.kind==="file_job_status")return {...job,state:"completed",processed_bytes:job.total_bytes,files:job.files.map((f:any)=>({...f,state:"completed"}))};
      return original(command,args);
    };
  });
  await page.locator("#tab-files").click();await page.locator("#choose-files").click();await page.locator("#choose-output-folder").click();await page.locator("#run-file").click();await expect(page.locator("#file-job")).toContainText("sop:"+"1".repeat(32));
  const batch=await page.evaluate(()=>(window as any).requests.find((r:any)=>r.kind==="file_job_start").batch);expect(batch.operation.provider).toEqual({id:"1".repeat(32),binding:"c".repeat(64),require_pq:false});expect(batch.files).toHaveLength(2);expect(batch.password).toBeNull();
});

test("private SOP permission is explicit, key scoped and revoked by recheck",async({page})=>{
  await registerSopFixture(page);await page.locator("[data-extension-enable]").click();await page.locator("#engine-select").selectOption("1".repeat(32));await expect(page.locator('[data-engine-action="sign"]')).toHaveCount(0);await expect(page.locator("#engine-password")).toBeHidden();
  await page.locator(".sop-private-key").check();await page.locator("[data-extension-private-save]").click();await expect(page.locator('[data-engine-action="sign"]')).toBeVisible();await expect(page.locator("#engine-password")).toBeVisible();await expect(page.locator("#engine-identity option")).toHaveCount(2);
  const permission=await page.evaluate(()=>(window as any).requests.find((r:any)=>r.operation?.op==="private_access").operation);expect(permission).toMatchObject({binding:"c".repeat(64),keys:["A".repeat(64)]});expect(permission).not.toHaveProperty("password");
  await page.locator("[data-extension-private-revoke]").click();await expect(page.locator('[data-engine-action="sign"]')).toHaveCount(0);
  await page.locator(".sop-private-key").check();await page.locator("[data-extension-private-save]").click();await page.locator("[data-extension-recheck]").click();expect(await page.evaluate(()=>(window as any).engineRegistry.providers[0].private_access)).toBeNull();await expect(page.locator(".sop-private-key")).not.toBeChecked();
});
test("private SOP document signs with only the selected authorized key and clears its phrase",async({page})=>{
  await registerSopFixture(page);await page.locator("[data-extension-enable]").click();await page.locator(".sop-private-key").check();await page.locator("[data-extension-private-save]").click();await page.locator('[data-page="workspace"]').click();await page.locator("#editor-engine").selectOption("sop:"+"1".repeat(32));await page.locator("#editor-require-pq").uncheck();await page.locator("#signer").selectOption("A".repeat(64));await page.locator("#input").fill("private signature data");await page.locator("#operation-password").fill("one operation phrase");await page.locator('[data-action="sign"]').click();await expect(page.locator("#signature")).toHaveValue("mock detached signature");await expect(page.locator("#operation-password")).toHaveValue("");
  const op=await page.evaluate(()=>(window as any).requests.find((r:any)=>r.kind==="extension_task_start"&&r.operation.settings?.action==="sign").operation);expect(op).toMatchObject({password:"one operation phrase",settings:{private_key:"A".repeat(64),provider_binding:"c".repeat(64)}});
});

test("profile switching also clears the engine workspace and its certificate selections", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator('[data-page="engines"]').click();
  await page.locator("#engine-input").fill("private workspace content"); await page.locator(".engine-recipient").first().check(); await page.locator("#engine-identity").selectOption("A".repeat(64));
  await page.locator('[data-page="workspaceProfiles"]').click(); page.once("dialog", dialog => dialog.accept()); await page.locator("[data-profile-switch]").last().click();
  await page.locator('[data-page="engines"]').click(); await expect(page.locator("#engine-input")).toHaveValue(""); await expect(page.locator("#engine-identity")).toHaveValue("");
  await expect(page.locator(".engine-recipient")).not.toBeChecked(); await expect(page.locator(".metadata-card").first()).toContainText("Native Work");
});

async function mockWorkspace(page: Page) {
  await page.addInitScript(() => {
    const requests: Record<string, any>[] = [];
    const workspace = { base_directory: "/tmp/data", portable: true, active_id: "default", revision: 0, profiles: [
      { id: "default", name: "Default", directory: "/tmp/data", external: false, available: true },
      { id: "1".repeat(32), name: "Work", directory: "/tmp/data/profiles/" + "1".repeat(32), external: false, available: true },
    ] };
    let sequence = 2, folders = 0;
    const summary = { name: "Default", created_at: 1792022400, includes_private: true, openpgp: 2, openpgp_private: 2, pq: 1, pq_private: 1, groups: 1, categories: 1, revocations: 2, unavailable_private_parts: 0, digest: "a".repeat(64) };
    const snapshot = () => ({ workspace: structuredClone(workspace), openpgp: [{ fingerprint: (workspace.active_id === "default" ? "A" : "B").repeat(40), label: workspace.active_id === "default" ? "Alice" : "Bob", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" });
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: { invoke: async (command: string, args: Record<string, any>) => {
      if (command === "plugin:dialog|save") return "/tmp/profile.azbackup";
      if (command === "plugin:dialog|open") return args.options.directory ? ++folders === 1 ? "/tmp/external" : "/tmp/existing-profile" : "/tmp/input.azbackup";
      if (!args.request) return;
      const request = args.request; requests.push(structuredClone(request));
      if (request.kind === "file_job_current") return null;
      if (request.kind !== "workspace") return snapshot();
      const operation = request.operation;
      if (operation.op === "list") return snapshot();
      if (operation.op === "backup") return { path: operation.path, backup: summary };
      if (operation.op === "inspect_backup") { if (operation.password !== "correct archive passphrase") throw new Error("Authentication failed"); return summary; }
      if (operation.expected_revision !== workspace.revision) throw new Error("stale revision");
      if (["create", "attach", "restore"].includes(operation.op)) {
        const id = String(sequence++).repeat(32);
        const directory = operation.op === "attach" ? operation.directory : operation.parent ? `${operation.parent}/Azrem-profile-${id}` : `${workspace.base_directory}/profiles/${id}`;
        workspace.profiles.push({ id, name: operation.name, directory, external: Boolean(operation.parent || operation.directory), available: true }); workspace.revision++;
        return { ...snapshot(), ...(operation.op === "restore" ? { restored_profile: id, backup: summary } : { created_profile: id }) };
      }
      if (operation.op === "switch") workspace.active_id = operation.id;
      if (operation.op === "rename") workspace.profiles.find(profile => profile.id === operation.id)!.name = operation.name;
      if (operation.op === "remove") workspace.profiles = workspace.profiles.filter(profile => profile.id !== operation.id);
      workspace.revision++;
      return snapshot();
    } } });
  });
}

test("profile switching confirms document closure and clears buffers and key selections", async ({ page }) => {
  await mockWorkspace(page); await page.goto("/");
  await page.locator("#input").fill("private draft from first profile");
  await page.locator("#signature").fill("old detached signature");
  await page.locator(".recipient-check").check(); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator('[data-page="workspaceProfiles"]').click();
  page.once("dialog", dialog => dialog.dismiss());
  await page.locator("[data-profile-switch]").last().click();
  await expect(page.locator(".profile-indicator")).toContainText("Default");
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.filter(request => request.operation?.op === "switch").length)).toBe(0);
  page.once("dialog", dialog => dialog.accept());
  await page.locator("[data-profile-switch]").last().click();
  await expect(page.locator(".profile-indicator")).toContainText("Work");
  await page.locator('[data-page="workspace"]').click();
  await expect(page.locator("#input")).toHaveValue(""); await expect(page.locator("#signature")).toHaveValue(""); await expect(page.locator("#output")).toHaveValue("");
  await expect(page.locator("#signer")).toHaveValue(""); await expect(page.locator(".recipient-check")).not.toBeChecked();
  await expect(page.locator(".recipient strong")).toHaveText("Bob"); await expect(page.locator("#document-tabs button")).toHaveCount(1);
});

test("collective backup and inspected restore use separate passphrases and preserve the active profile", async ({ page }) => {
  await mockWorkspace(page); await page.goto("/");
  await page.locator("#input").fill("keep this active document");
  await page.locator('[data-page="workspaceProfiles"]').click();
  await page.locator("#backup-password").fill("correct archive passphrase"); await page.locator("#backup-confirm").fill("different archive passphrase");
  await page.locator('#backup-form button[type="submit"]').click(); await expect(page.locator("#status")).toContainText("ne correspondent pas");
  await page.locator("#backup-confirm").fill("correct archive passphrase"); await page.locator("#backup-key-password").fill("existing OpenPGP key passphrase");
  await page.locator('#backup-form button[type="submit"]').click();
  await expect(page.locator("#backup-report")).toContainText("OpenPGP / privés locaux"); await expect(page.locator("#backup-password")).toHaveValue("");
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "backup")?.operation)).toMatchObject({ path: "/tmp/profile.azbackup", include_private: true, password: "correct archive passphrase", key_password: "existing OpenPGP key passphrase" });
  await page.locator("#choose-backup").click(); await page.locator("#restore-password").fill("wrong archive passphrase"); await page.locator("#inspect-backup").click();
  await expect(page.locator("#backup-preview")).toHaveCount(0); await expect(page.locator("#status")).toContainText("Authentication failed");
  await page.locator("#restore-password").fill("correct archive passphrase"); await page.locator("#inspect-backup").click();
  await expect(page.locator("#backup-preview")).toContainText("a".repeat(64)); await expect(page.locator("#restore-password")).toHaveValue("");
  await page.locator("#restore-password").fill("correct archive passphrase"); await page.locator("#restore-key-password").fill("existing OpenPGP key passphrase"); await page.locator("#restore-name").fill("Recovered");
  await page.locator('#restore-profile-form button[type="submit"]').click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "restore")?.operation)).toMatchObject({ expected_digest: "a".repeat(64), expected_revision: 0, name: "Recovered", parent: null });
  await expect(page.locator(".profile-indicator")).toContainText("Default");
  await page.locator('[data-page="workspace"]').click(); await expect(page.locator("#input")).toHaveValue("keep this active document");
});

test("profile storage, registration and renaming are explicit and translated", async ({ page }) => {
  await mockWorkspace(page); await page.goto("/"); await page.locator('[data-page="workspaceProfiles"]').click();
  await page.locator("#profile-parent").click(); await page.locator("#new-profile-name").fill("Travel"); await page.locator('#create-profile-form button[type="submit"]').click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "create")?.operation)).toMatchObject({ name: "Travel", parent: "/tmp/external", expected_revision: 0 });
  const created = "2".repeat(32); await page.locator(`#profile-name-${created}`).fill("Travel <script>unsafe</script>"); await page.locator(`[data-profile-rename="${created}"]`).click();
  await expect(page.locator(".metadata-card").last()).toContainText("Travel <script>unsafe</script>"); await expect(page.locator(".metadata-card script")).toHaveCount(0);
  await page.locator("#attach-profile-name").fill("Attached"); await page.locator('#attach-profile-form button[type="submit"]').click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "attach")?.operation)).toMatchObject({ name: "Attached", directory: "/tmp/existing-profile", expected_revision: 2 });
  await page.locator(`[data-profile-remove="${created}"]`).click(); await expect(page.locator(`[data-profile-rename="${created}"]`)).toHaveCount(0);
  await page.locator("#language").selectOption("en"); await expect(page.getByRole("heading", { level: 1 })).toHaveText("Your profiles and backups");
  await page.locator("#language").selectOption("kab"); await expect(page.getByRole("heading", { level: 1 })).toHaveText("Imaɣnuyen d yiklasen-ik");
});

test("editor tabs preserve independent buffers, names and mode-specific documents", async ({ page }) => {
  await page.goto("/");
  await page.locator("#document-name").fill("Alpha");
  await page.locator("#input").fill("premier document");
  await page.locator("#signature").fill("signature alpha");
  await page.locator("#new-document").click();
  await expect(page.locator("#input")).toHaveValue("");
  await page.locator("#document-name").fill("Beta");
  await page.locator("#input").fill("deuxième document");
  await page.locator("#pgp-options summary").click();
  await page.locator("#signature-mode").selectOption("embedded");
  await page.locator("#language").selectOption("en");
  await page.locator("#document-tabs button").first().click();
  await expect(page.locator("#input")).toHaveValue("premier document");
  await expect(page.locator("#signature")).toHaveValue("signature alpha");
  await expect(page.locator("#document-name")).toHaveValue("Alpha");
  await page.locator("#document-tabs button").first().press("ArrowRight");
  await expect(page.locator("#input")).toHaveValue("deuxième document");
  await expect(page.locator("#signature")).toHaveCount(0);
  await page.locator("#duplicate-document").click();
  await expect(page.locator("#input")).toHaveValue("deuxième document");
  await expect(page.locator("#document-tabs button")).toHaveCount(3);
  page.once("dialog", dialog => dialog.dismiss());
  await page.locator("#close-document").click();
  await expect(page.locator("#document-tabs button")).toHaveCount(3);
  page.once("dialog", dialog => dialog.accept());
  await page.locator("#close-document").click();
  await expect(page.locator("#document-tabs button")).toHaveCount(2);
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#input")).toHaveValue("");
  await page.locator("#input").fill("document quantique");
  await page.locator('[data-mode="openpgp"]').click();
  await expect(page.locator("#input")).toHaveValue("premier document");
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#input")).toHaveValue("document quantique");
});

test("text outputs and verification reports belong to their document and edits invalidate verification", async ({ page }) => {
  await page.addInitScript(() => {
    const fingerprint = "A".repeat(40);
    const state = { openpgp: [{ fingerprint, label: "Alice", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    Object.assign(window, { isTauri: true, __TAURI_INTERNALS__: { invoke: async (_command: string, args: { request: Record<string, any> }) => {
      if (!args.request) return;
      const request = args.request;
      if (request.kind === "file_job_current") return null;
      if (request.kind === "text") return request.action === "sign" ? { output: `signature:${request.input}` } : { verified: true, fingerprint, verification: { all_valid: true, expected_signer: fingerprint, expected_signer_matches: true, decryption_ok: false, content_released: false, signatures: [] } };
      return state;
    } } });
  });
  await page.goto("/");
  await page.locator("#input").fill("alpha"); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator('[data-action="sign"]').click();
  await page.locator("#new-document").click();
  await expect(page.locator("#signer")).toHaveValue("");
  await expect(page.locator("#output")).toHaveValue("");
  await page.locator("#input").fill("beta"); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator('[data-action="sign"]').click();
  await page.locator("#document-tabs button").first().click();
  await expect(page.locator("#signature")).toHaveValue("signature:alpha");
  await expect(page.locator("#output")).toHaveValue("signature:alpha");
  await page.locator('[data-action="verify"]').click();
  await expect(page.locator("#verification-report")).toHaveCount(1);
  await page.locator("#document-tabs button").last().click();
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#signature")).toHaveValue("signature:beta");
  await page.locator("#document-tabs button").first().click();
  await expect(page.locator("#verification-report")).toHaveCount(1);
  await page.locator("#input").fill("changed after verification");
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#status")).not.toContainText("Signature cryptographiquement valide");
});

async function mockMailEditor(page: Page, compose: boolean) {
  await page.addInitScript(({ compose }) => {
    const fingerprint = "A".repeat(40), requests: Record<string, any>[] = [];
    const state = { openpgp: [{ fingerprint, label: "Alice", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    const headers = { from: "<script>untrusted sender</script>", to: "reader@example.invalid", subject: "Received subject" };
    const opaque = { kind: "encrypted", headers, text: null, html_source: null, attachments: [], released: false, verified: false, verification: null };
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: { invoke: async (command: string, args: Record<string, any>) => {
      if (command === "plugin:dialog|open") return compose ? ["/tmp/rapport ɣ.bin"] : ["/tmp/incoming.eml"];
      if (command === "plugin:dialog|save") { Object.assign(window, { saveSuggestion: args.options.defaultPath }); return args.options.defaultPath.endsWith(".bin") ? "/tmp/extracted.bin" : "/tmp/exported.eml"; }
      if (!args.request) return;
      const request = args.request; requests.push(structuredClone(request));
      if (request.kind === "file_job_current") return null;
      if (request.kind !== "mail") return state;
      const operation = request.operation;
      if (operation.op === "open") return { eml_base64: "b3JpZ2luYWw=", view: opaque };
      if (operation.op === "compose") return { eml_base64: "ZW5jcnlwdGVk", view: opaque };
      if (operation.op === "process") {
        if (operation.action === "decrypt") return { ...opaque, released: true, text: "decrypted but not verified", html_source: '<img src="https://remote.invalid/pixel"><script>window.pwned=true</script>', attachments: [{ name: "../../escape.bin", media_type: "application/octet-stream", size: 3, data_base64: "AP8q" }] };
        return { ...opaque, verification: { all_valid: false, expected_signer: fingerprint, expected_signer_matches: false, decryption_ok: true, content_released: false, signatures: [{ status: "missing_key", key_id: "1234", fingerprint: null, primary_fingerprint: null, identity: "Unknown", created_at: null, expires_at: null, public_key_algorithm: null, hash_algorithm: null, trust: null, key_expired: false, key_revoked: false, signature_expired: false }] } };
      }
      return { path: operation.path };
    } } });
  }, { compose });
}

test("advanced MIME draft controls submit protected headers, threading, HTML source and CID resources", async ({ page }) => {
  await mockMailEditor(page, true); await page.goto("/"); await page.locator("#new-mail").click();
  await page.locator("#mail-from").fill("alice@example.invalid"); await page.locator("#mail-to").fill("bob@example.invalid"); await page.locator("#mail-subject").fill("protected subject");
  await page.locator("#mail-cc").fill("carol@example.invalid"); await page.locator("#mail-reply-to").fill("reply@example.invalid");
  await page.locator("#mail-in-reply-to").evaluate((element: HTMLInputElement) => { element.closest("details")!.open = true; });
  await page.locator("#mail-in-reply-to").fill("<origin@example.invalid>"); await page.locator("#mail-references").fill("<previous@example.invalid> <origin@example.invalid>");
  await page.locator("#mail-use-html").check(); await page.locator("#mail-html-draft").fill('<p>html<img src="cid:logo@azrem"><script>window.pwned=true</script></p>');
  await page.locator("#mail-layout").selectOption("combined"); await page.locator("#mail-add-attachments").click(); await page.locator("#mail-cid-0").fill("logo@azrem");
  await expect(page.locator(".mail-editor script, .mail-editor img")).toHaveCount(0); await expect(page.locator('[data-mail-compose="encrypt"]')).toBeDisabled();
  await page.locator(".recipient-check").check(); await page.locator("#signer").selectOption("A".repeat(40)); await page.locator('[data-mail-compose="encrypt_sign"]').click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((request: any) => request.operation?.op === "compose")?.operation)).toMatchObject({ headers: { cc: "carol@example.invalid", reply_to: "reply@example.invalid", in_reply_to: "<origin@example.invalid>" }, options: { protected_headers: "rfc9788", encryption_layout: "combined", html: '<p>html<img src="cid:logo@azrem"><script>window.pwned=true</script></p>' }, attachments: [{ content_id: "logo@azrem" }] });
  await expect(page.locator("#mail-save-result")).toBeVisible(); await page.locator("#mail-hp").selectOption("legacy_v1");
  await expect(page.locator("#mail-save-result")).toHaveCount(0); await expect(page.locator('[data-mail-compose="encrypt"]')).toBeEnabled();
});

async function mockProtectedMail(page: Page) {
  await page.addInitScript(() => {
    const requests: Record<string, any>[] = []; let checks = 0; const fingerprint = "A".repeat(40);
    const outer = { from: "alice@example.invalid", to: "bob@example.invalid", subject: "[...]" };
    const inner = { from: "alice@example.invalid", to: "bob@example.invalid", subject: "Secret subject", reply_to: "trusted@example.invalid", message_id: "<origin@example.invalid>" };
    const opaque = { kind: "encrypted", headers: outer, text: null, html_source: null, attachments: [], released: false, verified: false, encrypted: true, verification: null, protected_headers: null };
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: { invoke: async (command: string, args: Record<string, any>) => {
      if (command === "plugin:dialog|open") return ["/tmp/protected.eml"];
      if (!args.request) return;
      const request = args.request; requests.push(structuredClone(request));
      if (request.kind === "file_job_current") return null;
      if (request.kind !== "mail") return { openpgp: [{ fingerprint, label: "Alice", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
      const operation = request.operation;
      if (operation.op === "open") return { eml_base64: "b3JpZ2luYWw=", view: opaque };
      if (operation.op === "respond") return { headers: { from: operation.identity, to: "trusted@example.invalid", subject: "Re: Secret subject", in_reply_to: "<origin@example.invalid>" }, text: "> verified quoted body", attachments: [], options: { html: null, protected_headers: "rfc9788", encryption_layout: "nested", require_encryption: true } };
      if (operation.op === "process") {
        const accepted = ++checks < 3;
        return { ...opaque, released: accepted, verified: accepted, text: accepted ? "verified body" : null, protected_headers: accepted ? { scheme: "rfc9788", headers: inner, fields: ["From", "To", "Subject", "Reply-To", "Message-ID"], authenticated: true, encrypted: true, sender_mismatch: checks === 2, outer_differences: ["Subject"], outer_tampering: checks === 2 ? ["From"] : [] } : null, verification: { all_valid: accepted, expected_signer: fingerprint, expected_signer_matches: accepted, decryption_ok: true, content_released: accepted, signatures: [] } };
      }
      return {};
    } } });
  });
}

test("verified protected headers drive assisted replies in independent encrypted drafts", async ({ page }) => {
  await mockProtectedMail(page); await page.goto("/"); await page.locator("#open-eml").click();
  await expect(page.locator('[data-mail-respond="reply"]')).toBeDisabled(); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator('[data-mail-read="decrypt_verify"]').click(); await expect(page.locator("#mail-protected-headers")).toContainText("Secret subject");
  await expect(page.locator("#mail-protected-headers")).toContainText("authentifiés"); await page.locator("#mail-response-identity").fill("bob@example.invalid");
  await page.locator('[data-mail-respond="reply"]').click();
  await expect(page.locator("#mail-subject")).toHaveValue("Re: Secret subject"); await expect(page.locator("#mail-to")).toHaveValue("trusted@example.invalid");
  await expect(page.locator("#mail-body")).toHaveValue("> verified quoted body"); await expect(page.locator('[data-mail-compose="plain"]')).toBeDisabled(); await expect(page.locator('[data-mail-compose="sign"]')).toBeDisabled();
  await expect(page.locator(".recipient-check")).not.toBeChecked(); await expect(page.locator("#signer")).toHaveValue("");
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((request: any) => request.operation?.op === "respond")?.operation)).toMatchObject({ response: "reply", identity: "bob@example.invalid", expected: "A".repeat(40), eml_base64: "b3JpZ2luYWw=" });
  await page.locator('#document-tabs [data-document]').nth(1).click(); await expect(page.locator("#mail-protected-headers")).toContainText("Secret subject");
});

test("sender mismatches block automatic replies and failed checks clear protected metadata", async ({ page }) => {
  await mockProtectedMail(page); await page.goto("/"); await page.locator("#open-eml").click(); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator('[data-mail-read="decrypt_verify"]').click(); await expect(page.locator("#mail-protected-headers")).toBeVisible();
  await page.locator("#signer").selectOption(""); await expect(page.locator("#mail-protected-headers")).toHaveCount(0); await expect(page.locator("#mail-view-text")).toHaveCount(0);
  await page.locator('[data-mail-read="decrypt_verify"]').click(); await expect(page.locator("#mail-protected-headers")).toContainText("diffère");
  await expect(page.locator('[data-mail-respond="reply"]')).toBeDisabled(); await expect(page.locator('[data-mail-respond="forward_attachment"]')).toBeEnabled();
  await page.locator('[data-mail-read="decrypt_verify"]').click(); await expect(page.locator("#mail-protected-headers")).toHaveCount(0); await expect(page.locator("#mail-view-text")).toHaveCount(0);
  await expect(page.locator('[data-mail-respond="forward_attachment"]')).toBeDisabled();
});

test("IM transport is explicit per text document and its phrase is never retained", async ({ page }) => {
  await mockEngines(page); await page.goto("/"); await page.locator("#editor-im").check();
  await expect(page.locator("#tab-files")).toBeDisabled(); await expect(page.locator("#signature")).toHaveCount(0);
  await expect(page.locator('[data-action="sign"]')).toHaveCount(0); await expect(page.locator('[data-action="verify"]')).toHaveCount(0);
  await page.locator("#editor-im-phrase").fill("shared IM phrase"); await page.locator("#input").fill("IM plaintext");
  await page.locator(".recipient-check").check(); await page.locator('[data-action="encrypt"]').click(); await expect(page.locator("#output")).toHaveValue("4GpgFrontendIMtoken");
  await expect(page.locator("#editor-im-phrase")).toHaveValue(""); await expect.poll(() => page.evaluate(() => (window as any).requests.find((request: any) => request.kind === "text")?.im_phrase)).toBe("shared IM phrase");
  await page.locator("#new-document").click(); await expect(page.locator("#editor-im")).not.toBeChecked(); await page.locator('#document-tabs [data-document]').first().click(); await expect(page.locator("#editor-im")).toBeChecked();
  await page.locator("#editor-engine").selectOption("rpgp"); await expect(page.locator("#editor-im")).toBeChecked(); await page.locator(".recipient-check").check(); await page.locator('[data-action="encrypt"]').click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((request: any) => request.operation?.op === "text")?.operation)).toMatchObject({ im: true, im_phrase: null, settings: { engine: "rpgp", require_pq: true } });
});

test("PGP/MIME drafts keep attachments and export the exact protected result; edits invalidate it", async ({ page }) => {
  await mockMailEditor(page, true); await page.goto("/");
  await page.locator("#new-mail").click();
  await page.locator("#mail-from").fill("Aɣurzil <alice@example.invalid>");
  await page.locator("#mail-to").fill("bob@example.invalid");
  await page.locator("#mail-subject").fill("Azul MIME");
  await page.locator("#mail-body").fill("Izen d ufaylu yeddan");
  await page.locator("#mail-add-attachments").click();
  await page.locator(".recipient-check").check(); await page.locator("#signer").selectOption("A".repeat(40));
  await page.locator("#operation-password").fill("long MIME passphrase");
  await page.locator('[data-mail-compose="encrypt_sign"]').click();
  await expect(page.locator("#mail-save-result")).toBeVisible();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "compose")?.operation)).toMatchObject({
    protection: "encrypt_sign", headers: { from: "Aɣurzil <alice@example.invalid>", to: "bob@example.invalid", subject: "Azul MIME" }, text: "Izen d ufaylu yeddan", attachments: [{ kind: "file", path: "/tmp/rapport ɣ.bin" }], recipients: ["A".repeat(40)], signer: "A".repeat(40), password: "long MIME passphrase",
  });
  await expect(page.locator("#operation-password")).toHaveValue("");
  await page.locator("#mail-save-result").click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "save_eml")?.operation)).toMatchObject({ eml_base64: "ZW5jcnlwdGVk", path: "/tmp/exported.eml" });
  await page.locator("#mail-body").fill("new draft contents");
  await expect(page.locator("#mail-save-result")).toHaveCount(0);
  await page.locator("#language").selectOption("kab");
  await expect(page.locator("#mail-body")).toHaveValue("new draft contents");
  await page.locator("#document-tabs button").first().click();
  await expect(page.locator("#input")).toHaveValue("");
  await page.locator("#document-tabs button").last().click();
  await expect(page.locator("#mail-subject")).toHaveValue("Azul MIME");
});

test("received EML stays immutable and failed verification withholds prior plaintext and attachments", async ({ page }) => {
  await mockMailEditor(page, false); await page.goto("/");
  await page.locator("#open-eml").click();
  await expect(page.locator(".mail-headers")).toContainText("<script>untrusted sender</script>");
  await expect(page.locator(".mail-editor script")).toHaveCount(0);
  await page.locator('[data-mail-read="decrypt"]').click();
  await expect(page.locator("#mail-view-text")).toHaveValue("decrypted but not verified");
  await expect(page.locator("#mail-view-html")).toHaveValue(/<script>/);
  await expect(page.locator(".mail-editor img, .mail-editor script")).toHaveCount(0);
  await page.locator('[data-mail-extract="0"]').click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { saveSuggestion: string }).saveSuggestion)).toBe("escape.bin");
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "save_attachment")?.operation)).toMatchObject({ data_base64: "AP8q", path: "/tmp/extracted.bin" });
  await page.locator('[data-mail-read="decrypt_verify"]').click();
  await expect(page.locator("#mail-view-text")).toHaveCount(0);
  await expect(page.locator("[data-mail-extract]")).toHaveCount(0);
  await expect(page.locator("#mail-verification")).toContainText("Clé publique manquante");
  await page.locator("#mail-save-original").click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.operation?.op === "save_eml")?.operation.eml_base64)).toBe("b3JpZ2luYWw=");
});

async function mockFileJobs(page: Page, scenario: "success" | "cancel" | "verify" | "resume") {
  await page.addInitScript(({ scenario }) => {
    const requests: Record<string, any>[] = [];
    const fingerprint = "A".repeat(40);
    const state = { openpgp: [{ fingerprint, label: "Alice", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    let files = [{ source: "/tmp/one.bin", destination: "/tmp/out/one.bin.gpg", signature: null }, { source: "/tmp/two<script>.bin", destination: "/tmp/out/two<script>.bin.gpg", signature: null }];
    let polls = 0, signature = 0, cancelled = false;
    const workspace = { base_directory: "/tmp/portable", portable: true, active_id: "1".repeat(32), revision: 1, profiles: [{ id: "1".repeat(32), name: "Recovered profile", directory: "/tmp/portable/profiles/" + "1".repeat(32), external: false, available: true }] };
    if (scenario === "resume") Object.assign(state, { workspace });
    const snapshot = (complete = false, cancelled = false) => ({ id: 17, workspace: scenario === "resume" ? workspace : undefined, mode: scenario === "resume" ? "pq" : "openpgp", action: scenario === "verify" ? "verify" : "encrypt", state: cancelled ? "cancelled" : complete ? scenario === "verify" ? "completed_with_errors" : "completed" : "running", total_bytes: 200, processed_bytes: complete ? 200 : cancelled ? 100 : polls >= 2 ? 150 : 50,
      files: files.map((file, index) => {
        const done = complete || ((polls >= 2 || cancelled) && index === 0);
        const unverified = done && scenario === "verify" && index === 0;
        const report = scenario === "verify" && done ? { all_valid: !unverified, expected_signer: null, expected_signer_matches: null, decryption_ok: false, content_released: false, signatures: [{ status: unverified ? "missing_key" : "valid", key_id: fingerprint.slice(-16), fingerprint: unverified ? null : fingerprint, primary_fingerprint: unverified ? null : fingerprint, identity: "Signer <script>untrusted</script>", created_at: null, expires_at: null, public_key_algorithm: 22, hash_algorithm: 8, trust: "undefined", key_expired: false, key_revoked: false, signature_expired: false }] } : null;
        return { ...file, state: cancelled && !done ? "cancelled" : unverified ? "unverified" : done ? "completed" : index === 0 || polls >= 2 ? "running" : "pending",
          progress: { input_bytes: done ? 100 : index === 0 || polls >= 2 ? 50 : 0, total_bytes: 100, output_bytes: done && scenario !== "verify" ? 150 : 0, phase: "reading" },
          outcome: done ? { written: scenario !== "verify", path: scenario !== "verify" ? file.destination : null, verified: scenario === "verify" && !unverified, fingerprint: null, verification: report } : null, error: null };
      }) });
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: {
      invoke: async (command: string, args: Record<string, any>) => {
        if (command === "plugin:dialog|open") {
          if (args.options.directory) return "/tmp/out";
          if (args.options.multiple) return ["/tmp/one.bin", "/tmp/two<script>.bin"];
          return `/tmp/signature-${++signature}.asc`;
        }
        if (command === "plugin:dialog|save") return args.options.defaultPath;
        if (!args.request) return;
        const request = args.request;
        requests.push(structuredClone(request));
        if (request.kind === "bootstrap") return state;
        if (request.kind === "file_job_current") return scenario === "resume" ? snapshot() : null;
        if (request.kind === "file_job_start") { files = request.batch.files; return snapshot(); }
        if (request.kind === "file_job_status") { polls++; return snapshot(!cancelled && scenario !== "cancel" && polls >= 6, cancelled); }
        if (request.kind === "file_job_cancel") { cancelled = true; return snapshot(false, true); }
        return state;
      },
    } });
  }, { scenario });
}

async function mockTrees(page: Page, recovery = false) {
  await page.addInitScript(({ recovery }) => {
    const requests: Record<string, any>[] = []; let directories = 0, retries = 0;
    let files = [{ source: "/tmp/input.gpg", destination: "/tmp/plain", signature: null }]; let task = "crypto", action = "decrypt";
    const snapshot = (state: string) => ({ id: 91, mode: "openpgp", task, action, state, resumable: state === "interrupted", total_bytes: 20, processed_bytes: state === "completed" ? 20 : 0,
      files: files.map(file => ({ ...file, state: state === "completed" ? "completed" : "pending", progress: { input_bytes: state === "completed" ? 20 : 0, total_bytes: 20, output_bytes: 0, phase: "processing" }, outcome: null, error: null })) });
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: { invoke: async (command: string, args: Record<string, any>) => {
      if (command === "plugin:dialog|open") return args.options.directory ? ++directories === 1 ? "/tmp/source/Projet" : "/tmp/output" : ["/tmp/archive.tar.gz"];
      if (!args.request) return;
      const request = args.request; requests.push(structuredClone(request));
      if (request.kind === "file_job_current") return recovery ? snapshot("interrupted") : null;
      if (request.kind === "file_tree") return { root: "/tmp/source/Projet", files: [{ source: "/tmp/source/Projet/a/same.txt", relative: "Projet/a/same.txt" }, { source: "/tmp/source/Projet/b/same.txt", relative: "Projet/b/same.txt" }], directories: ["Projet", "Projet/a", "Projet/b", "Projet/empty"] };
      if (request.kind === "file_job_start") { files = request.batch.files; task = request.batch.operation.task; action = request.batch.operation.action; return snapshot("running"); }
      if (request.kind === "file_job_resume") { if (++retries === 1) throw new Error("source changed; overwrite refused"); return snapshot("running"); }
      if (request.kind === "file_job_status") return snapshot("completed");
      return { openpgp: [{ fingerprint: "A".repeat(40), label: "Alice", secret: true, encrypt: true, sign: true }], pq: [], unlocked: null, gpg_version: "GnuPG test", engine_error: "" };
    } } });
  }, { recovery });
}

test("recursive folders preserve nested destinations and submit empty directory plans", async ({ page }) => {
  await mockTrees(page); await page.goto("/"); await page.locator(".recipient-check").check(); await page.locator("#tab-files").click();
  await page.locator("#choose-tree").click(); await page.locator("#choose-output-folder").click();
  await expect(page.locator(".file-queue-item")).toHaveCount(2);
  await expect(page.locator(".file-queue-item").first()).toContainText("/tmp/output/Projet/a/same.txt.gpg");
  await expect(page.locator(".file-queue-item").last()).toContainText("/tmp/output/Projet/b/same.txt.gpg");
  await page.locator("#run-file").click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((r: any) => r.kind === "file_job_start")?.batch)).toMatchObject({ output_root: "/tmp/output", directories: ["Projet", "Projet/a", "Projet/b", "Projet/empty"], source_roots: ["/tmp/source/Projet"], operation: { task: "crypto", recipients: ["A".repeat(40)] }, files: [{ source: "/tmp/source/Projet/a/same.txt", destination: "/tmp/output/Projet/a/same.txt.gpg", signature: null }, { source: "/tmp/source/Projet/b/same.txt", destination: "/tmp/output/Projet/b/same.txt.gpg", signature: null }] });
  await expect(page.locator("#status")).toContainText("Lot terminé");
});

test("archives are explicit unencrypted tasks with gzip choice and extraction destinations", async ({ page }) => {
  await mockTrees(page); await page.goto("/"); await page.locator(".recipient-check").check(); await page.locator("#tab-files").click();
  await page.locator("#file-action").selectOption("archive_create"); await expect(page.locator(".file-workspace")).toContainText("n’est pas chiffrée");
  await page.locator("#choose-tree").click(); await page.locator("#choose-output-folder").click(); await page.locator("#archive-gzip").uncheck();
  await expect(page.locator(".file-queue-item")).toContainText("/tmp/output/Projet.tar"); await page.locator("#run-file").click();
  await expect(page.locator("#status")).toContainText("Lot terminé");
  await expect.poll(() => page.evaluate(() => (window as any).requests.find((r: any) => r.kind === "file_job_start")?.batch)).toMatchObject({ operation: { task: "archive_create", recipients: [], groups: [], signer: "" }, password: null });
  await page.locator("#file-action").selectOption("archive_extract"); await expect(page.locator(".file-queue-item")).toHaveCount(0);
  await page.locator("#choose-files").click(); await expect(page.locator(".file-queue-item")).toContainText("/tmp/output/archive.tar.gz.extracted"); await page.locator("#run-file").click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.filter((r: any) => r.kind === "file_job_start").at(-1)?.batch.operation.task)).toBe("archive_extract");
});

test("interrupted batches require explicit recovery and a fresh phrase and expose recovery failures", async ({ page }) => {
  await mockTrees(page, true); await page.goto("/");
  await expect(page.locator("#resume-file-job")).toBeEnabled(); await expect(page.locator("#file-job")).toContainText("Interrompu");
  await expect.poll(() => page.evaluate(() => (window as any).requests.filter((r: any) => r.kind === "file_job_resume").length)).toBe(0);
  await page.locator("#resume-file-job").click(); await expect(page.locator("#status")).toContainText("source changed");
  await expect(page.locator("#resume-file-job")).toBeEnabled(); await page.locator("#pgp-options summary").click();
  await page.locator("#operation-password").fill("fresh recovery phrase"); await page.locator("#resume-file-job").click();
  await expect.poll(() => page.evaluate(() => (window as any).requests.filter((r: any) => r.kind === "file_job_resume").at(-1))).toMatchObject({ id: 91, password: "fresh recovery phrase" });
  await expect(page.locator("#status")).toContainText("Lot terminé"); await expect(page.locator("#operation-password")).toHaveValue("");
  await expect.poll(() => page.evaluate(() => (window as any).requests.filter((r: any) => r.kind === "file_job_start").length)).toBe(0);
});

test("file batches submit multiple destinations and show byte progress without blocking cancellation", async ({ page }) => {
  await mockFileJobs(page, "success");
  await page.goto("/");
  await page.locator(".recipient-check").check();
  await page.locator("#tab-files").click();
  await page.locator("#choose-files").click();
  await expect(page.locator(".file-queue-item")).toHaveCount(2);
  await page.locator("#choose-output-folder").click();
  await page.locator("#run-file").click();
  await expect(page.locator("#batch-progress")).toHaveAttribute("max", "200");
  await expect(page.locator("#cancel-file-job")).toBeEnabled();
  await expect(page.locator('[data-mode="pq"]')).toBeDisabled();
  await expect(page.locator("#choose-files")).toBeDisabled();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.kind === "file_job_start")?.batch)).toMatchObject({
    operation: { mode: "openpgp", action: "encrypt", recipients: ["A".repeat(40)], options: { armor: false, signature_mode: "detached" } },
    files: [{ source: "/tmp/one.bin", destination: "/tmp/out/one.bin.gpg", signature: null }, { source: "/tmp/two<script>.bin", destination: "/tmp/out/two<script>.bin.gpg", signature: null }],
  });
  await expect(page.locator(".file-job-item.completed")).toHaveCount(2);
  await expect(page.locator("#run-file")).toBeEnabled();
  await expect(page.locator("#status")).toContainText("Lot terminé");
  await expect(page.locator("#file-job script")).toHaveCount(0);
});

test("file batch cancellation preserves completed results and leaves the rest cancelled", async ({ page }) => {
  await mockFileJobs(page, "cancel");
  await page.goto("/");
  await page.locator(".recipient-check").check();
  await page.locator("#tab-files").click();
  await page.locator("#choose-files").click();
  await page.locator("#choose-output-folder").click();
  await page.locator("#run-file").click();
  await expect(page.locator(".file-job-item.completed")).toHaveCount(1);
  await page.locator("#cancel-file-job").click();
  await expect(page.locator("#status")).toContainText("Lot annulé");
  await expect(page.locator(".file-job-item.cancelled")).toHaveCount(1);
  await expect(page.locator(".file-job-item.completed")).toHaveCount(1);
  await expect(page.locator(".file-job-item.completed")).toContainText("/tmp/out/one.bin.gpg");
  await expect(page.locator("#run-file")).toBeEnabled();
});

test("detached batch verification requires explicit pairing and renders separate signature reports", async ({ page }) => {
  await mockFileJobs(page, "verify");
  await page.goto("/");
  await page.locator("#tab-files").click();
  await page.locator("#file-action").selectOption("verify");
  await page.locator("#choose-files").click();
  await page.locator("#run-file").click();
  await expect(page.locator("#status")).toContainText("Associez une signature détachée");
  await page.locator('[data-file-signature="0"]').click();
  await page.locator('[data-file-signature="1"]').click();
  await page.locator("#run-file").click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.find(request => request.kind === "file_job_start")?.batch.files)).toEqual([
    { source: "/tmp/one.bin", destination: null, signature: "/tmp/signature-1.asc" }, { source: "/tmp/two<script>.bin", destination: null, signature: "/tmp/signature-2.asc" },
  ]);
  await expect(page.locator("#status")).toContainText("Lot terminé avec des échecs");
  await expect(page.locator("#file-verification-0")).toContainText("Clé publique manquante");
  await expect(page.locator("#file-verification-1")).toContainText("Signature valide");
  await expect(page.locator("#file-job script")).toHaveCount(0);
  await expect(page.locator(".file-job-item.unverified")).toHaveCount(1);
});

test("a running file batch is recovered after webview initialization without starting it twice", async ({ page }) => {
  await mockFileJobs(page, "resume");
  await page.goto("/");
  await expect(page.locator("#batch-progress")).toBeVisible();
  await expect(page.locator('[data-mode="pq"]')).toHaveClass(/active/);
  await expect(page.locator("#file-job")).toContainText("Suivi du lot");
  await expect(page.locator(".profile-indicator")).toContainText("Recovered profile");
  await expect(page.locator("#status")).toContainText("Lot terminé");
  await expect.poll(() => page.evaluate(() => (window as unknown as { requests: Record<string, any>[] }).requests.filter(request => request.kind === "file_job_start").length)).toBe(0);
});

async function mockOrganization(page: Page) {
  await page.addInitScript(() => {
    const alice = "A".repeat(40), bob = "B".repeat(40);
    const team = "1".repeat(32), work = "2".repeat(32);
    const keys = [
      { fingerprint: alice, label: "Alice", uids: ["Alice <alice@example.invalid>"], secret: true, sign: true, encrypt: true, certify: true, owner_trust: "u", created_at: 100 },
      { fingerprint: bob, label: "Bob <script>unsafe</script>", uids: ["Bob", "Bobby <work@example.invalid>"], secret: false, sign: false, encrypt: true, certify: false, owner_trust: "q", created_at: 200 },
    ];
    const organization = { kind: "azrem-organization", version: 1, revision: 1,
      groups: [{ id: team, name: "Équipe", email: "", comment: "", members: [{ kind: "key", fingerprint: alice }, { kind: "key", fingerprint: bob }] }],
      categories: [{ id: work, mode: "openpgp", name: "Travail", color: "#44aa99", fingerprints: [bob] }],
    };
    const material = (fingerprint: string) => ({ fingerprint, key_id: fingerprint.slice(-16), algorithm: "EdDSA", algorithm_id: 22, curve: "ed25519", bits: 255,
      created_at: 100, expires_at: null, last_update: null, usages: ["sign", "certify"], validity: "u", revoked: false, expired: false, disabled: false,
      secret_present: fingerprint === alice, secret_available: fingerprint === alice, on_card: false, token: null, keygrip: null });
    let checked = false, certified = false, revoked = false, serial = 3;
    const details = (fingerprint: string) => ({ primary: material(fingerprint), subkeys: [], version: 4, owner_trust: keys.find(k => k.fingerprint === fingerprint)!.owner_trust,
      certifications_checked: checked, user_ids: ["uid-one", "uid-two"].map((hash, i) => ({ hash, label: i ? "Bobby <work@example.invalid>" : "Bob", attribute: false,
        primary: !i, revoked: false, validity: "q", created_at: 100, expires_at: null, certifications: fingerprint === bob && (certified || checked) ? [{
          signer_key_id: alice.slice(-16), signer_fingerprint: alice, identity: "Alice", created_at: 100, expires_at: null, signature_class: "10x", checked,
          validity: i ? "?" : "!", revoked: revoked && !i, revocation: false,
        }] : [] })) });
    const snapshot = () => ({ openpgp: keys, pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "", organization,
      group_states: organization.groups.map(g => ({ id: g.id, enabled: true, fingerprints: [alice, bob], problems: [] })) });
    const requests: Record<string, any>[] = [];
    Object.assign(window, { isTauri: true, requests, __TAURI_INTERNALS__: {
      invoke: async (_command: string, args: { request: Record<string, any> }) => {
        if (!args.request) return;
        const request = args.request;
        requests.push(structuredClone(request));
        if (request.kind === "key_details") return details(request.fingerprint);
        if (request.kind === "text") return { output: "group ciphertext", verified: false };
        if (request.kind === "group_trust") {
          for (const key of keys) key.owner_trust = ({ unknown: "q", never: "n", marginal: "m", full: "f", ultimate: "u" } as Record<string, string>)[request.level];
          return snapshot();
        }
        if (request.kind === "manage_trust") {
          const operation = request.operation;
          if (operation.op === "set_owner_trust") {
            for (const key of keys) if (operation.fingerprints.includes(key.fingerprint)) key.owner_trust = ({ unknown: "q", never: "n", marginal: "m", full: "f", ultimate: "u" } as Record<string, string>)[operation.level];
          }
          if (operation.op === "check_certifications") checked = true;
          if (operation.op === "certify_uid") { certified = true; checked = true; }
          if (operation.op === "revoke_certification") revoked = true;
          return { ...snapshot(), ...(operation.fingerprint ? { details: details(operation.fingerprint) } : {}) };
        }
        if (request.kind === "organize") {
          if (request.expected_revision !== organization.revision) throw new Error("stale revision");
          const operation = request.operation;
          if (operation.op === "put_group") {
            const group = { id: operation.id || String(serial++).repeat(32), name: operation.name, email: operation.email, comment: operation.comment, members: operation.members };
            const index = organization.groups.findIndex(g => g.id === group.id);
            if (index < 0) organization.groups.push(group); else organization.groups[index] = group;
          }
          if (operation.op === "delete_group") organization.groups = organization.groups.filter(g => g.id !== operation.id);
          if (operation.op === "put_category") {
            const category = { id: operation.id || String(serial++).repeat(32), mode: operation.mode, name: operation.name, color: operation.color, fingerprints: operation.fingerprints };
            const index = organization.categories.findIndex(c => c.id === category.id);
            if (index < 0) organization.categories.push(category); else organization.categories[index] = category;
          }
          if (operation.op === "delete_category") organization.categories = organization.categories.filter(c => c.id !== operation.id);
          organization.revision++;
        }
        return snapshot();
      },
    } });
  });
}

const lastRequest = (page: Page) => page.evaluate(() => (window as unknown as { requests: Record<string, unknown>[] }).requests.at(-1));

async function mockKeyservers(page: Page) {
  await mockOrganization(page);
  await page.addInitScript(() => {
    const globals = window as unknown as { requests: Record<string, any>[]; __TAURI_INTERNALS__: { invoke: (command: string, args: { request: Record<string, any> }) => Promise<any> } };
    const invoke = globals.__TAURI_INTERNALS__.invoke;
    globals.__TAURI_INTERNALS__.invoke = async (command, args) => {
      const request = args.request;
      if (!/^(keyserver_|wkd_|vks_)/.test(request.kind)) return invoke(command, args);
      globals.requests.push(structuredClone(request));
      const state = await invoke(command, { request: { kind: "bootstrap" } });
      const remote = "E".repeat(40);
      if (request.kind === "keyserver_search") return { server: request.server, truncated: false, keys: [{ reference: remote, algorithm: 1, bits: 4096, created_at: 100, expires_at: null, revoked: false, expired: false, uids: ["Remote <script>unsafe</script>"] }] };
      if (request.kind === "keyserver_preview") {
        const certificate = await invoke(command, { request: { kind: "key_details", fingerprint: "B".repeat(40) } });
        return { ...certificate, primary: { ...certificate.primary, fingerprint: remote, key_id: remote.slice(-16) }, user_ids: [{ ...certificate.user_ids[0], label: "Remote <script>unsafe</script>" }] };
      }
      if (request.kind === "keyserver_import") {
        state.openpgp.push({ fingerprint: remote, label: "Remote", secret: false, sign: false, encrypt: true, owner_trust: "q" });
        return { ...state, import_report: { imported: 1, unchanged: 0, secret_imported: 0 } };
      }
      const refresh = request.kind === "keyserver_refresh";
      if (refresh) state.openpgp[1].revoked = true;
      if (request.kind === "wkd_preview") return { email: request.email, method: "advanced", url: "https://openpgpkey.example.invalid/.well-known/openpgp/hu/example.invalid/hash", certificate: { primary: { fingerprint: "D".repeat(40), key_id: "D".repeat(16), algorithm: "ed25519", bits: 255, created_at: 1700000000, expires_at: null, revoked: false, expired: false, secret: false, capabilities: ["C", "S"] }, user_ids: [{ label: "WKD <script>x</script> <wkd@example.invalid>", hash: "H1", revoked: false, expired: false, attribute: false, certifications: [] }], subkeys: [], owner_trust: "-" } };
      if (request.kind === "wkd_import") { state.openpgp = [...state.openpgp, { fingerprint: request.fingerprint, label: "WKD <wkd@example.invalid>", secret: false, encrypt: true, sign: false, revoked: false, expired: false, owner_trust: "-" }]; return { ...state, import_report: { imported: 1, unchanged: 0, secret_imported: 0 } }; }
      if (request.kind === "vks_upload") return { server: request.server, fingerprint: request.fingerprint, token: "vks-tok-1", statuses: [{ address: "alice@example.invalid", status: "unpublished" }, { address: "pub@example.invalid", status: "published" }] };
      if (request.kind === "vks_request_verify") return { server: request.server, fingerprint: "A".repeat(40), statuses: [{ address: "alice@example.invalid", status: "pending" }, { address: "pub@example.invalid", status: "published" }] };
      return { ...state, keyserver_report: { server: request.server, operation: refresh ? "refresh" : "publish", items: request.fingerprints.map((fingerprint: string, index: number) => ({
        fingerprint, success: !refresh || !index, import_report: refresh && !index ? { imported: 0, unchanged: 1, secret_imported: 0, new_user_ids: 1, new_revocations: 1 } : null,
        error: refresh && index ? "HTTP 503 <script>untrusted</script>" : null,
      })) } };
    };
  });
}

const keyserverRequests = (page: Page) => page.evaluate(() => (window as unknown as { requests: Record<string, unknown>[] }).requests.filter(request => String(request.kind).startsWith("keyserver_")));

test("keyservers require explicit search, preview and fingerprint import; changing server clears stale results", async ({ page }) => {
  await mockKeyservers(page);
  await page.goto("/");
  await page.locator('[data-page="keyservers"]').click();
  await expect.poll(() => keyserverRequests(page)).toHaveLength(0);
  await page.locator("#keyserver-url").fill("https://keys.example.invalid");
  await page.locator("#keyserver-query").fill("remote@example.invalid");
  await page.locator('#keyserver-search-form button').click();
  await expect(page.locator("#keyserver-results")).toContainText("Remote <script>unsafe</script>");
  await expect(page.locator("#keyserver-results script")).toHaveCount(0);
  await page.locator("[data-keyserver-preview]").click();
  await expect(page.locator(".keyserver-fingerprint")).toHaveText("E".repeat(40));
  await expect(page.locator("#keyserver-preview")).toContainText("non importé");
  await expect.poll(() => keyserverRequests(page)).toHaveLength(2);
  await page.locator("#keyserver-url").fill("https://another.example.invalid");
  await expect(page.locator("#keyserver-import")).toHaveCount(0);
  await expect(page.locator("[data-keyserver-preview]")).toHaveCount(0);
  await page.locator('#keyserver-search-form button').click();
  await page.locator("[data-keyserver-preview]").click();
  await page.locator("#keyserver-import").click();
  await expect(page.locator("#status")).toContainText("1 / 0 / 0");
  await expect.poll(async () => (await keyserverRequests(page)).at(-1)).toEqual({ kind: "keyserver_import", server: "https://another.example.invalid", fingerprint: "E".repeat(40) });
  await expect(page.locator(".keyserver-local-key")).toHaveCount(3);
  await page.locator("#language").selectOption("kab");
  await expect(page.locator('[data-page="keyservers"]')).toHaveText("⇄Iqeddacen n tisura");
  await expect(page.locator("#keyserver-url")).toHaveValue("https://another.example.invalid");
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#keyserver-search-form")).toHaveCount(0);
  await expect(page.locator(".notice")).toContainText("HKP");
  await expect.poll(() => keyserverRequests(page)).toHaveLength(5);
});

test("keyserver publication is explicit and refresh failures retain a per-key report and updated snapshot", async ({ page }) => {
  await mockKeyservers(page);
  await page.goto("/");
  await page.locator('[data-page="keyservers"]').click();
  await page.locator("#keyserver-refresh").click();
  await expect(page.locator("#status")).toContainText("Sélectionnez entre 1 et 20");
  await expect.poll(() => keyserverRequests(page)).toHaveLength(0);
  await page.locator(".keyserver-local-key").first().check();
  await page.locator(".keyserver-local-key").last().check();
  await page.locator("#keyserver-publish").click();
  await expect.poll(async () => (await keyserverRequests(page)).at(-1)).toEqual({ kind: "keyserver_publish", server: "https://keyserver.ubuntu.com", fingerprints: ["A".repeat(40), "B".repeat(40)] });
  await expect(page.locator("#keyserver-report")).toContainText("Requête acceptée");
  await page.locator("#keyserver-refresh").click();
  await expect(page.locator("#status")).toContainText("Opération avec échecs");
  await expect(page.locator("#keyserver-report .metadata-card")).toHaveCount(2);
  await expect(page.locator("#keyserver-report")).toContainText("HTTP 503 <script>untrusted</script>");
  await expect(page.locator("#keyserver-report script")).toHaveCount(0);
  await expect(page.locator("#keyserver-report")).toContainText("1 / 0 / 0 / 1");
  await page.locator('[data-page="identities"]').click();
  await expect(page.locator(".key-card").last()).toContainText("Clé révoquée");
});

test("WKD previews and imports by verified fingerprint, and VKS uploads and requests email verification", async ({ page }) => {
  await mockKeyservers(page);
  await page.goto("/");
  await page.locator('[data-page="keyservers"]').click();
  await page.locator("#wkd-email").fill("wkd@example.invalid");
  await page.locator("#wkd-search-form button").click();
  await expect(page.locator(".wkd-fingerprint")).toHaveText("D".repeat(40));
  await expect(page.locator("#wkd-preview")).toContainText("advanced");
  await expect(page.locator("#wkd-preview")).toContainText("WKD <script>x</script>");
  await expect(page.locator("#wkd-preview script")).toHaveCount(0);
  await expect(page.locator("#wkd-preview svg.fingerprint-qr")).toBeVisible();
  await expect(page.locator("#wkd-preview .fingerprint-block")).toHaveCount(10);
  await expect(page.locator("#wkd-preview .fingerprint-randomart")).toContainText("+-----------------+");
  await page.locator("#wkd-fp-compare").fill(`openpgp4fpr:${"dddd ".repeat(10)}`);
  await expect(page.locator("#wkd-preview .fingerprint-compare-status")).toContainText("Empreinte identique");
  await page.locator("#wkd-fp-compare").fill("0".repeat(40));
  await expect(page.locator("#wkd-preview .fingerprint-compare-status")).toContainText("Empreinte différente");
  await page.locator("#wkd-email").fill("other@example.invalid");
  await expect(page.locator("#wkd-import")).toHaveCount(0);
  await page.locator("#wkd-email").fill("wkd@example.invalid");
  await page.locator("#wkd-search-form button").click();
  await page.locator("#wkd-import").click();
  await expect(page.locator("#status")).toContainText("1 / 0 / 0");
  await expect(page.locator(".keyserver-local-key")).toHaveCount(3);
  await page.locator("#keyserver-url").fill("https://keys.openpgp.org");
  await page.locator(".keyserver-local-key").first().check();
  await page.locator("#vks-upload").click();
  await expect(page.locator(".vks-fingerprint")).toHaveText("A".repeat(40));
  await expect(page.locator("#vks-report")).toContainText("Non publiée");
  await expect(page.locator("#vks-report")).toContainText("Publiée");
  await page.locator("#vks-verify-form button").click();
  await expect(page.locator("#vks-report")).toContainText("En attente de validation");
  await expect(page.locator("#status")).toContainText("Demande de vérification envoyée");
});

test("smartcard detection is explicit, escapes metadata, and requires confirmation before key transfer", async ({ page }) => {
  await mockKeyservers(page);
  await page.addInitScript(() => {
    const globals = window as unknown as { requests: Record<string, any>[]; __TAURI_INTERNALS__: { invoke: (command: string, args: { request: Record<string, any> }) => Promise<any> } };
    const invoke = globals.__TAURI_INTERNALS__.invoke;
    globals.__TAURI_INTERNALS__.invoke = async (command, args) => {
      const request = args.request;
      if (request.kind !== "smartcard") return invoke(command, args);
      globals.requests.push(structuredClone(request));
      const card_status = {
        present: true, reader: "Yubico YubiKey 5", serial: request.operation.op === "select_card" ? request.operation.serial : "D2760001240103040006123456780000",
        available_serials: ["D2760001240103040006123456780000", "D2760001240103040006876543210000"],
        application_type: "OPENPGP", application_version: "0304", manufacturer: "Yubico",
        cardholder_name: "Jane <script>xss</script>", language: "fr", url: "https://example.invalid/jane.asc",
        login: "jane", force_signature_pin: true, pin_retries: [3, 0, 3], signature_counter: 12,
        slots: [
          { slot: 1, role: "sign", fingerprint: request.operation.op === "key_to_card" ? request.operation.subkey_fingerprint : null, created_at: 1700000000, keygrip: null, attributes: "22 ed25519", touch_policy: request.operation.op === "set_touch_policy" ? request.operation.policy : "on" },
          { slot: 2, role: "encrypt", fingerprint: null, created_at: null, keygrip: null, attributes: "18 cv25519", touch_policy: "cached" },
          { slot: 3, role: "authenticate", fingerprint: null, created_at: null, keygrip: null, attributes: "22 ed25519", touch_policy: "off" },
        ],
        message: null,
      };
      if (request.operation.op === "key_to_card" || request.operation.op === "fetch_public_key") {
        const state = await invoke(command, { request: { kind: "bootstrap" } });
        return { ...state, card_status };
      }
      return { card_status };
    };
  });
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  const scRequests = () => page.evaluate(() => (window as unknown as { requests: Record<string, unknown>[] }).requests.filter(r => r.kind === "smartcard"));
  await expect.poll(scRequests).toHaveLength(0);
  await page.locator("#smartcard-detect").click();
  await expect(page.locator("#smartcard-panel")).toContainText("Yubico");
  await expect(page.locator("#smartcard-panel")).toContainText("Jane <script>xss</script>");
  await expect(page.locator("#smartcard-panel script")).toHaveCount(0);
  await expect(page.locator("[data-card-slot]")).toHaveCount(3);
  await page.locator("[data-select-key]").first().click();
  await expect(page.locator("#smartcard-transfer-form button")).toBeVisible();
  await page.locator("#smartcard-transfer-form button").click();
  await expect(page.locator("#status")).toContainText("Cochez la confirmation");
  await expect.poll(scRequests).toHaveLength(1);
  await page.locator("#smartcard-transfer-confirm").check();
  await page.locator("#smartcard-transfer-form button").click();
  await expect.poll(scRequests).toHaveLength(2);
  await expect(page.locator('[data-card-slot="1"]')).toContainText("A".repeat(40));
  await page.locator('[data-smartcard-pin="user"]').click();
  await expect.poll(scRequests).toHaveLength(3);
  await expect(page.locator("#smartcard-select-card")).toBeVisible();
  await page.locator("#smartcard-select-card").selectOption("D2760001240103040006876543210000");
  await page.locator("#smartcard-switch-form button").click();
  await expect.poll(scRequests).toHaveLength(4);
  await page.locator("#sc-touch-policy").selectOption("cached");
  await page.locator("#smartcard-touch-form button").click();
  await expect.poll(scRequests).toHaveLength(5);
  await expect(page.locator('[data-card-slot="1"]')).toContainText("cached");
});

test("Web of Trust graph visualizes verified third-party certification chains and escapes labels", async ({ page }) => {
  await mockKeyservers(page);
  await page.addInitScript(() => {
    const globals = window as unknown as { __TAURI_INTERNALS__: { invoke: (command: string, args: { request: Record<string, any> }) => Promise<any> } };
    const invoke = globals.__TAURI_INTERNALS__.invoke;
    globals.__TAURI_INTERNALS__.invoke = async (command, args) => {
      const request = args.request;
      if (request.kind === "key_details") {
        const base = await invoke(command, args);
        return {
          ...base,
          certifications_checked: true,
          primary: { ...base.primary, validity: "f" },
          user_ids: [{
            ...base.user_ids[0],
            certifications: [
              { signer_key_id: "BBBBBBBBBBBBBBBB", signer_fingerprint: "B".repeat(40), identity: "Certifier <script>bad</script>", created_at: 1700000000, expires_at: null, signature_class: "13x", checked: true, validity: "!", revoked: false, revocation: false },
            ],
          }],
        };
      }
      return invoke(command, args);
    };
  });
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await page.locator("[data-select-key]").first().click();
  await expect(page.locator("#wot-graph")).toBeVisible();
  await expect(page.locator("#wot-graph svg.wot-svg")).toBeVisible();
  await expect(page.locator("#wot-graph .wot-path-item")).toHaveCount(1);
  await expect(page.locator("#wot-graph")).toContainText("Validité complète");
  await expect(page.locator("#wot-graph script")).toHaveCount(0);
});

test("Shamir secret sharing splits into shares, reconstructs secret and escapes hostile labels", async ({ page }) => {
  await mockKeyservers(page);
  await page.addInitScript(() => {
    const globals = window as unknown as { __TAURI_INTERNALS__: { invoke: (command: string, args: { request: Record<string, any> }) => Promise<any> } };
    const invoke = globals.__TAURI_INTERNALS__.invoke;
    globals.__TAURI_INTERNALS__.invoke = async (command, args) => {
      const request = args.request;
      if (request.kind === "shamir") {
        if (request.operation.op === "split") {
          return { set_id: "a".repeat(32), threshold: request.operation.threshold, total: request.operation.total, label: request.operation.label, shares: Array.from({ length: request.operation.total }, (_, i) => JSON.stringify({ kind: "azrem-shamir-share", index: i + 1 })) };
        }
        return { set_id: "a".repeat(32), label: "Coffre <script>x</script>", threshold: 2, total: 3, used_indices: [1, 2], secret: "my-recovered-master-key" };
      }
      return invoke(command, args);
    };
  });
  await page.goto("/");
  await page.locator('[data-page="workspaceProfiles"]').click();
  await page.locator("#shamir-secret").fill("my-recovered-master-key");
  await page.locator("#shamir-label").fill("Coffre <script>x</script>");
  await page.locator("#shamir-threshold").fill("2");
  await page.locator("#shamir-total").fill("3");
  await page.locator("#shamir-split-form button").click();
  await expect(page.locator("#shamir-shares-output .metadata-card")).toHaveCount(3);
  await expect(page.locator("#shamir-shares-output script")).toHaveCount(0);
  await page.locator(".shamir-paperkey-share").first().click();
  await expect(page.locator("#paperkey-preview")).toBeVisible();
  await expect(page.locator("#paperkey-preview svg.fingerprint-qr")).toHaveCount(1);
  await expect(page.locator("#paperkey-preview .paperkey-lines")).toContainText("001 |");
  await expect(page.locator("#paperkey-preview script")).toHaveCount(0);
  await page.locator("#paperkey-close").click();
  await expect(page.locator("#paperkey-preview")).toHaveCount(0);
  await page.locator("#shamir-shares-input").fill('{"index":1}\n{"index":2}');
  await page.locator("#shamir-combine-form button").click();
  await expect(page.locator("#shamir-recovered-secret")).toHaveValue("my-recovered-master-key");
  await expect(page.locator("#shamir-combine-output script")).toHaveCount(0);
});

test("recipient groups stay selected across searches and missing selected groups block encryption", async ({ page }) => {
  await mockOrganization(page);
  await page.goto("/");
  await page.locator('.recipient-check[value="' + "A".repeat(40) + '"]').check();
  await page.locator(".group-check").check();
  await expect(page.locator("#recipient-summary")).toContainText("Destinataires sélectionnés: 2 / 1");
  await page.locator("#key-search").fill("alice");
  await expect(page.locator(".group-check")).toHaveCount(0);
  await expect(page.locator("#recipient-summary")).toContainText("Équipe");
  await page.locator("#input").fill("message aux deux membres");
  await page.locator('[data-action="encrypt"]').click();
  await expect(page.locator("#output")).toHaveValue("group ciphertext");
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "text", recipients: ["A".repeat(40)], groups: ["1".repeat(32)] });
  await page.locator("#key-search").fill("work@example.invalid");
  await expect(page.locator(".recipient-check")).toHaveCount(1);
  await expect(page.locator(".recipient strong")).toHaveText("Bob <script>unsafe</script>");
  await expect(page.locator(".recipient script")).toHaveCount(0);
  await page.locator("#key-search").fill("BBBB BBBB BBBB BBBB BBBB BBBB BBBB BBBB BBBB BBBB");
  await expect(page.locator(".recipient-check")).toHaveCount(1);
  await page.locator('[data-page="organization"]').click();
  await page.locator("[data-delete-group]").click();
  await expect(page.locator("[data-delete-group]")).toHaveCount(0);
  await page.locator('[data-page="workspace"]').click();
  await expect(page.locator("#recipient-summary")).toContainText("Groupe indisponible");
  await page.locator('[data-action="encrypt"]').click();
  await expect(page.locator("#status")).toContainText("Groupe indisponible");
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "organize", operation: { op: "delete_group" } });
  await page.locator("[data-clear-recipients]").click();
  await expect(page.locator("#recipient-summary")).toContainText("Destinataires sélectionnés: 0 / 0");
});

test("bulk marking survives filters, category membership updates and organization forms use revisions", async ({ page }) => {
  await mockOrganization(page);
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await page.locator("#mark-visible").click();
  await page.locator("#key-filter").selectOption("public");
  await expect(page.locator(".key-card")).toHaveCount(1);
  await expect(page.locator(".bulk-actions")).toContainText("Clés marquées: 2");
  await page.locator("#bulk-trust-level").selectOption("full");
  await page.locator("#bulk-trust").click();
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "manage_trust", operation: { op: "set_owner_trust", fingerprints: ["A".repeat(40), "B".repeat(40)], level: "full" } });
  await page.locator("#category-add-marked").click();
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "organize", expected_revision: 1, operation: { op: "put_category", fingerprints: ["B".repeat(40), "A".repeat(40)] } });
  await page.locator("#key-filter").selectOption("category:" + "2".repeat(32));
  await expect(page.locator(".key-card")).toHaveCount(2);
  await expect(page.locator(".category-badge")).toHaveCount(2);
  await page.locator("#key-sort").selectOption("created");
  await page.locator("#key-direction").selectOption("desc");
  await expect(page.locator(".key-card").first()).toContainText("Bob");
  await page.locator('[data-page="organization"]').click();
  await page.locator("#group-name").fill("Groupe imbriqué");
  await page.locator(".group-member-group").check();
  await page.locator('#group-form button[type="submit"]').click();
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "organize", expected_revision: 2, operation: { op: "put_group", members: [{ kind: "group", id: "1".repeat(32) }] } });
  await expect(page.locator("[data-edit-group]")).toHaveCount(2);
  await page.locator("#category-name").fill("Personnel");
  await page.locator(".category-member").first().check();
  await page.locator('#category-form button[type="submit"]').click();
  await expect(page.locator("[data-edit-category]")).toHaveCount(2);
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#group-form")).toHaveCount(0);
  await expect(page.locator("[data-edit-category]")).toHaveCount(0);
  await page.locator('[data-mode="openpgp"]').click();
  await expect(page.locator("[data-edit-category]")).toHaveCount(2);
});

test("trust and targeted certifications submit their own signer, UID, scope and passphrase", async ({ page }) => {
  await mockOrganization(page);
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await page.locator("#selected-key").selectOption("B".repeat(40));
  await expect(page.locator("#owner-trust-level")).toHaveValue("unknown");
  await page.locator("#owner-trust-level").selectOption("marginal");
  await page.locator('#owner-trust-form button').click();
  await expect(page.locator("#owner-trust-level")).toHaveValue("marginal");
  await page.locator("#certification-uid").selectOption("uid-two");
  await page.locator("#certification-signer").selectOption("A".repeat(40));
  await page.locator("#certification-scope").selectOption("exportable");
  await page.locator("#certification-level").selectOption("3");
  await page.locator("#certification-expiry").selectOption("2y");
  await page.locator("#certification-password").fill("certifier test passphrase");
  await page.locator('#certification-form button[type="submit"]').click();
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "manage_trust", password: "certifier test passphrase", operation: {
    op: "certify_uid", fingerprint: "B".repeat(40), uid_hash: "uid-two", signer: "A".repeat(40), scope: "exportable", level: 3, expiry: "2y",
  } });
  await expect(page.locator("#certification-password")).toHaveValue("");
  await page.locator("#check-certifications").click();
  await expect(page.locator(".certification").first()).toContainText("Signature valide");
  await expect(page.locator(".certification").last()).toContainText("Clé publique manquante");
  await page.locator("#certification-signer").selectOption("A".repeat(40));
  await page.locator("#revoke-certification").click();
  await expect(page.locator("#status")).toContainText("confirmation");
  await page.locator("#confirm-key-change").check();
  await page.locator("#revoke-certification").click();
  await expect.poll(() => lastRequest(page)).toMatchObject({ kind: "manage_trust", operation: { op: "revoke_certification", uid_hash: "uid-one", signer: "A".repeat(40), confirmed: true } });
  await expect(page.locator(".certification").first()).toContainText("Clé révoquée");
  await page.locator('[data-page="organization"]').click();
  await page.locator("[data-edit-group]").click();
  await page.locator("#group-trust-level").selectOption("full");
  await page.locator("#apply-group-trust").click();
  await expect(page.locator("#status")).toContainText("Confiance / certifications actualisées");
  await page.locator('[data-page="identities"]').click();
  await expect(page.locator("#owner-trust-level")).toHaveValue("full");
});

test("preview cannot pretend to perform cryptographic operations", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("note")).toContainText("Aperçu navigateur");
  await expect(page.getByRole("button", { name: "Chiffrer", exact: true })).toBeDisabled();
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator(".notice")).toContainText("pas de compatibilité OpenPGP RFC 9980");
  await page.locator('[data-page="identities"]').click();
  await expect(page.getByRole("button", { name: "Créer les clés", exact: true })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Importer un fichier", exact: true })).toBeDisabled();
});

test("languages persist, editor values survive locale changes, and modes isolate documents", async ({ page }) => {
  await page.goto("/");
  await page.locator("#input").fill("Azul fell-awen");
  await page.locator("#language").selectOption("kab");
  await expect(page.locator("html")).toHaveAttribute("lang", "kab");
  await expect(page.locator("#input")).toHaveValue("Azul fell-awen");
  await expect(page.locator('[data-page="identities"]')).toContainText("Tamagit d tisura");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Tallunt n yiznan s wudem n tbaḍnit");
  await expect(page.locator('[data-action="encrypt"]')).toHaveText("Wgelhen");
  await expect(page.locator('[data-action="decrypt"]')).toHaveText("Kkes awgelhen");
  await expect(page.locator('[data-action="verify"]')).toHaveText("Selken");
  await page.reload();
  await expect(page.locator("#language")).toHaveValue("kab");
  await page.locator("#language").selectOption("en");
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await page.locator("#input").fill("mode-specific message");
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#input")).toHaveValue("");
  await page.locator("#tab-files").click();
  await expect(page.getByRole("button", { name: "Start batch" })).toBeDisabled();
});

test("generation profiles show exact sizes, preserve form contents and submit the selected profile", async ({ page }) => {
  await page.addInitScript(() => {
    const state = { openpgp: [], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    Object.assign(window, { isTauri: true, __TAURI_INTERNALS__: {
      invoke: async (_command: string, args: { request: { kind: string } }) => {
        if (!args.request) return;
        if (args.request.kind === "generate") Object.assign(window, { generatedRequest: args.request });
        return state;
      },
    } });
  });
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await expect(page.locator("#key-profile")).toHaveValue("rsa4096");
  await expect(page.locator("#generation-summary")).toContainText("4096 bits");
  await page.locator("#name").fill("Aɣurzil");
  await page.locator("#email").fill("test@example.invalid");
  await page.locator("#password").fill("a long test passphrase");
  await page.locator("#confirm").fill("a long test passphrase");
  await page.locator("#key-profile").selectOption("rsa3072");
  await expect(page.locator("#generation-summary")).toContainText("3072 bits");
  await expect(page.locator("#name")).toHaveValue("Aɣurzil");
  await expect(page.locator("#password")).toHaveValue("a long test passphrase");
  await page.getByRole("button", { name: "Créer les clés" }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { generatedRequest?: { profile: string } }).generatedRequest?.profile)).toBe("rsa3072");
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator("#key-profile")).toHaveValue("x25519_frodokem1344_slhdsa_sha2_256f");
  await expect(page.locator("#generation-summary")).toContainText("ML-KEM-1024");
  await expect(page.locator("#generation-summary")).toContainText("1568 octets (12544 bits)");
  await expect(page.locator("#generation-summary")).toContainText("2592 octets (20736 bits)");
  await expect(page.locator("#generation-summary")).toContainText("NIST 5");
  await page.locator("#key-profile").selectOption("mlkem768_mldsa65");
  await expect(page.locator("#generation-summary")).toContainText("1184 octets (9472 bits)");
  await expect(page.locator("#generation-summary")).toContainText("NIST 3");
  for (const selector of ["#language", "#key-profile", "#key-profile option"]) {
    await expect(page.locator(selector).first()).toHaveCSS("color", "rgb(23, 43, 54)");
    await expect(page.locator(selector).first()).toHaveCSS("background-color", "rgb(237, 243, 245)");
  }
});

test("desktop bridge keeps encryption, detached signing and verification separate", async ({ page }) => {
  const fingerprint = "ab".repeat(32);
  await page.addInitScript(({ fingerprint }) => {
    const state = { openpgp: [], pq: [{ fingerprint, label: "Aɣurzil <script>unsafe</script>", secret: true, encrypt: true, sign: true, parameters: [
      { usage: "sign", algorithm: "ML-DSA-65", bits: null, public_bytes: 1952, nist_category: 3 },
      { usage: "encrypt", algorithm: "ML-KEM-768", bits: null, public_bytes: 1184, nist_category: 3 },
    ] }], unlocked: fingerprint, gpg_version: "gpg test", engine_error: "" };
    Object.assign(window, {
      isTauri: true,
      __TAURI_INTERNALS__: {
        invoke: async (_command: string, args: { request: { kind: string; action?: string } }) => {
          if (!args.request) return;
          if (args.request.kind === "bootstrap") return state;
          if (args.request.kind === "text") {
            if (args.request.action === "verify") return { output: "", verified: true, fingerprint };
            return { output: args.request.action === "sign" ? "detached-test-signature" : "encrypted-test-message", verified: false };
          }
          throw new Error("unexpected test request");
        },
      },
    });
  }, { fingerprint });
  await page.goto("/");
  await expect(page.getByRole("note")).toHaveCount(0);
  await page.locator('[data-mode="pq"]').click();
  await expect(page.locator(".recipient strong")).toHaveText("Aɣurzil <script>unsafe</script>");
  await expect(page.locator(".recipient script")).toHaveCount(0);
  await page.locator(".recipient-check").check();
  await page.locator("#signer").selectOption(fingerprint);
  await page.locator("#input").fill("message original");
  await page.getByRole("button", { name: "Signer", exact: true }).click();
  await expect(page.locator("#input")).toHaveValue("message original");
  await expect(page.locator("#signature")).toHaveValue("detached-test-signature");
  await page.getByRole("button", { name: "Vérifier", exact: true }).click();
  await expect(page.locator("#status")).toContainText("Signature cryptographiquement valide");
  await expect(page.locator("#status")).toContainText(fingerprint);
  await page.getByRole("button", { name: "Chiffrer", exact: true }).click();
  await expect(page.locator("#output")).toHaveValue("encrypted-test-message");
  await expect(page.locator("#status")).not.toContainText("Signature cryptographiquement valide");
  await page.locator('[data-page="identities"]').click();
  await expect(page.locator("#generation-summary")).toContainText("1568 octets");
  await expect(page.locator(".key-card")).toContainText("1184 octets");
  await expect(page.locator(".key-card")).toContainText("ML-DSA-65");
  await expect(page.locator("#selected-key")).toHaveCSS("color", "rgb(23, 43, 54)");
});

test("OpenPGP combined operations render signature reports and withhold unverified content", async ({ page }) => {
  const fingerprint = "A".repeat(40);
  await page.addInitScript(({ fingerprint }) => {
    const state = { openpgp: [{ fingerprint, label: "Alice", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    let checks = 0;
    Object.assign(window, { isTauri: true, __TAURI_INTERNALS__: {
      invoke: async (_command: string, args: { request: { kind: string; action?: string } }) => {
        if (!args.request) return;
        if (args.request.kind === "bootstrap") return state;
        Object.assign(window, { lastRequest: args.request });
        if (args.request.action === "encrypt_sign") return { output: "encrypted-and-signed", verified: false };
        if (args.request.action === "decrypt_verify") {
          const valid = ++checks > 1;
          const signature = { status: valid ? "valid" : "missing_key", key_id: "ABCD", fingerprint: valid ? fingerprint : null, primary_fingerprint: valid ? fingerprint : null,
            identity: "Alice <script>unsafe</script>", created_at: 1792022400, expires_at: null, public_key_algorithm: 22, hash_algorithm: 8, trust: "undefined", key_expired: false, key_revoked: false, signature_expired: false };
          return { output: valid ? "verified plaintext" : "", verified: valid, fingerprint: valid ? fingerprint : null,
            verification: { signatures: valid ? [signature, { ...signature, identity: "Bob" }] : [signature], all_valid: valid, expected_signer: null, expected_signer_matches: null, decryption_ok: true, content_released: valid } };
        }
        if (args.request.action === "decrypt") return { output: "decrypted only", verified: false };
        return { output: "", verified: true, fingerprint };
      },
    } });
  }, { fingerprint });
  await page.goto("/");
  await page.locator(".recipient-check").check();
  await page.locator("#signer").selectOption(fingerprint);
  await page.locator("#input").fill("private text");
  await page.getByRole("button", { name: "Chiffrer + signer", exact: true }).click();
  await expect(page.locator("#output")).toHaveValue("encrypted-and-signed");
  await expect.poll(() => page.evaluate(() => (window as unknown as { lastRequest: { action: string } }).lastRequest.action)).toBe("encrypt_sign");
  await page.locator("#signer").selectOption("");
  await page.getByRole("button", { name: "Déchiffrer + vérifier", exact: true }).click();
  await expect(page.locator("#status")).toContainText("Vérification non validée");
  await expect(page.locator("#verification-report")).toContainText("Clé publique manquante");
  await expect(page.locator("#verification-report")).toContainText("Aucun contenu n’a été publié");
  await expect(page.locator("#output")).toHaveValue("");
  await expect(page.locator("#use-output")).toBeDisabled();
  await expect(page.locator("#verification-report script")).toHaveCount(0);
  await page.getByRole("button", { name: "Déchiffrer + vérifier", exact: true }).click();
  await expect(page.locator("#output")).toHaveValue("verified plaintext");
  await expect(page.locator(".signature-card")).toHaveCount(2);
  await expect(page.locator("#verification-report")).toContainText("SHA-256");
  await expect(page.locator("#verification-report")).toContainText("Non définie");
  await expect(page.locator("#status")).toContainText("Signature cryptographiquement valide");
  await page.getByRole("button", { name: "Déchiffrer", exact: true }).click();
  await expect(page.locator("#verification-report")).toHaveCount(0);
  await expect(page.locator("#status")).not.toContainText("Signature cryptographiquement valide");
  await page.locator(".pgp-options summary").click();
  await page.locator("#signature-mode").selectOption("clear");
  await expect(page.locator("#signature")).toHaveCount(0);
  await expect(page.locator(".editor-body")).toContainText("message signé intégré ou en clair");
});

test("OpenPGP private backup options and binary import are sent to the desktop bridge", async ({ page }) => {
  const fingerprint = "B".repeat(40);
  await page.addInitScript(({ fingerprint }) => {
    const state = { openpgp: [{ fingerprint, label: "Backup identity", secret: true, sign: true, encrypt: true }], pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "" };
    Object.assign(window, { isTauri: true, __TAURI_INTERNALS__: {
      invoke: async (command: string, args: { options?: { defaultPath?: string }; request?: { kind: string; path?: string } }) => {
        if (command === "plugin:dialog|save") { Object.assign(window, { saveSuggestion: args.options?.defaultPath }); return "/tmp/private-backup.gpg"; }
        if (command === "plugin:dialog|open") return "/tmp/private-backup.gpg";
        if (!args.request) return;
        if (args.request?.kind === "bootstrap") return state;
        if (args.request?.kind === "key_details") return null;
        Object.assign(window, { lastRequest: args.request });
        if (args.request?.kind === "save_export") return { path: args.request.path };
        return { ...state, import_report: { imported: 1, unchanged: 0, secret_imported: 1 } };
      },
    } });
  }, { fingerprint });
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await page.locator("#selected-key").selectOption(fingerprint);
  await page.locator("#export-mode").selectOption("minimal");
  await page.locator("#key-armor").uncheck();
  await page.locator("#export-password").fill("a long test passphrase");
  await page.getByRole("button", { name: "Exporter la clé privée OpenPGP", exact: true }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { lastRequest: { kind: string; secret: boolean; armor: boolean; export_mode: string } }).lastRequest)).toMatchObject({ kind: "save_export", secret: true, armor: false, export_mode: "minimal" });
  await expect.poll(() => page.evaluate(() => (window as unknown as { saveSuggestion: string }).saveSuggestion)).toBe(`${fingerprint}.secret.gpg`);
  await expect(page.locator("#export-password")).toHaveValue("");
  await page.getByRole("button", { name: "Exporter dans un fichier", exact: true }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { lastRequest: { secret: boolean; export_mode: string } }).lastRequest)).toMatchObject({ secret: false, export_mode: "full" });
  await page.locator("#import-password").fill("a long test passphrase");
  await page.getByRole("button", { name: "Importer un fichier", exact: true }).click();
  await expect.poll(() => page.evaluate(() => (window as unknown as { lastRequest: { kind: string; path: string } }).lastRequest)).toMatchObject({ kind: "import_file", path: "/tmp/private-backup.gpg" });
  await expect(page.locator("#status")).toContainText("1 / 0 / 1");
  await expect(page.locator("#import-password")).toHaveValue("");
});

async function mockLifecycle(page: Page, privatePrimary: boolean, advanced = false) {
  await page.addInitScript(({ privatePrimary, advanced, photo }) => {
    const fingerprint = "C".repeat(40);
    const subkey = "D".repeat(40);
    const part = (fp: string, usages: string[]) => ({ fingerprint: fp, key_id: fp.slice(-16), algorithm: fp === fingerprint ? "ed25519" : "cv25519", algorithm_id: fp === fingerprint ? 22 : 18, curve: fp === fingerprint ? "ed25519" : "cv25519", bits: 255,
      created_at: 1792022400, expires_at: 1823558400, last_update: null, usages, validity: "u", revoked: false, expired: false, disabled: false,
      secret_present: privatePrimary, secret_available: privatePrimary, on_card: false, token: null, keygrip: "E".repeat(40) });
    const uid = (label: string, hash: string, primary = false): Record<string, any> => ({ hash, label, attribute: false, primary, revoked: false, validity: "u", created_at: 1792022400, expires_at: null,
      certifications: [{ signer_key_id: fingerprint.slice(-16), signer_fingerprint: fingerprint, identity: label, created_at: 1792022400, expires_at: null, signature_class: "13x", checked: false, validity: "", revoked: false }] });
    const certificate = { primary: part(fingerprint, ["certify", "sign"]), subkeys: [part(subkey, ["encrypt"])],
      user_ids: [uid("Alice <alice@example.invalid>", "1".repeat(40), true), uid("Work <script>unsafe</script>", "2".repeat(40))], owner_trust: privatePrimary ? "u" : "-", version: 4 };
    let deleted = false;
    const snapshot = () => ({ openpgp: deleted ? [] : [{ fingerprint, label: "Alice", secret: privatePrimary, sign: privatePrimary && !certificate.primary.revoked, encrypt: !certificate.primary.revoked && certificate.subkeys.some(p => !p.revoked && p.usages.includes("encrypt")), revoked: certificate.primary.revoked }, ...(advanced ? [{ fingerprint: "F".repeat(40), label: "Public peer", secret: false, sign: false, encrypt: true, revoked: false }] : [])],
      pq: [], unlocked: null, gpg_version: "gpg test", engine_error: "", key_management: { passphrase_change: true }, ...(advanced ? { advanced_key_algorithms: [{ id: "ed25519", bits: 255, primary: true, usages: ["sign", "authenticate"] }, { id: "cv25519", bits: 255, primary: false, usages: ["encrypt"] }, { id: "nistp384", bits: 384, primary: true, usages: ["sign", "encrypt", "authenticate"] }, { id: "ed448", bits: 448, primary: true, usages: ["sign", "authenticate"] }] } : {}) });
    const requests: Record<string, unknown>[] = [];
    Object.assign(window, { lifecycleRequests: requests, isTauri: true, __TAURI_INTERNALS__: {
      invoke: async (command: string, args: { request?: Record<string, unknown>; options?: { defaultPath?: string; directory?: boolean } }) => {
        if (command === "plugin:dialog|save") return advanced ? `/tmp/${args.options?.defaultPath}` : "/tmp/lifecycle.rev";
        if (command === "plugin:dialog|open") return advanced ? args.options?.directory ? "/tmp/exports" : "/tmp/photo.jpg" : "/tmp/lifecycle.rev";
        if (!args.request) return;
        const request = args.request!;
        if (request.kind === "bootstrap") return snapshot();
        if (request.kind === "key_details") return structuredClone(certificate);
        requests.push(structuredClone(request));
        if (request.kind === "save_revocation") return { path: request.path };
        if (request.kind === "import_revocation") certificate.primary.revoked = true;
        const operation = request.operation as Record<string, unknown> | undefined;
        if (request.kind === "keys" && operation?.op === "generate") return { ...snapshot(), details: structuredClone(certificate), managed_fingerprint: fingerprint, generation_report: { fingerprint, subkeys: [subkey], complete: true, error: null } };
        if (request.kind === "keys" && operation?.op === "add_photo") { const added = uid("photo", "4".repeat(40)); added.attribute = true; added.photo = { jpeg_base64: photo, width: 2, height: 2 }; certificate.user_ids.push(added); }
        if (request.kind === "keys" && operation?.op === "manage_photo") { if (operation.action === "delete") certificate.user_ids = certificate.user_ids.filter(uid => uid.hash !== operation.uid_hash); else certificate.user_ids.find(uid => uid.hash === operation.uid_hash)!.revoked = true; }
        if (request.kind === "keys" && ["export_photo", "export_subkeys"].includes(String(operation?.op))) return { path: operation!.path };
        if (request.kind === "keys" && operation?.op === "batch") { const action = operation.action as Record<string, any>; return { ...snapshot(), key_batch_report: { succeeded: 1, failed: 1, items: [{ fingerprint, success: true, path: action.op === "export" ? `/tmp/exports/${fingerprint}.secret.asc` : null, changed_targets: action.op === "set_expiry" ? [fingerprint, subkey] : [], error: null }, { fingerprint: "F".repeat(40), success: false, path: null, changed_targets: [], error: "public-only certificate has no local private primary" }] } }; }
        if (operation?.op === "delete_subkey") { if (operation.scope === "secret") certificate.subkeys.find(part => part.fingerprint === operation.target)!.secret_available = false; else certificate.subkeys = certificate.subkeys.filter(part => part.fingerprint !== operation.target); }
        if (operation?.op === "set_expiry") {
          const target = operation.target ? certificate.subkeys.find(p => p.fingerprint === operation.target)! : certificate.primary;
          target.expires_at = 2000000000;
        }
        if (operation?.op === "set_primary_uid") certificate.user_ids.forEach(u => { u.primary = u.hash === operation.uid_hash; });
        if (operation?.op === "add_uid") certificate.user_ids.push(uid(`${operation.name} <${operation.email}>`, "3".repeat(40)));
        if (operation?.op === "revoke_uid") certificate.user_ids.find(u => u.hash === operation.uid_hash)!.revoked = true;
        if (operation?.op === "delete_uid") certificate.user_ids = certificate.user_ids.filter(u => u.hash !== operation.uid_hash);
        if (operation?.op === "revoke_subkey") certificate.subkeys.find(p => p.fingerprint === operation.target)!.revoked = true;
        if (operation?.op === "revoke_key") certificate.primary.revoked = true;
        if (operation?.op === "delete_key") deleted = true;
        return { ...snapshot(), details: deleted ? null : structuredClone(certificate), managed_fingerprint: fingerprint };
      },
    } });
  }, { privatePrimary, advanced, photo: readFileSync(new URL("../crates/azrem-core/tests/fixtures/photo-2x2.b64", import.meta.url), "utf8").trim() });
}

test("advanced generation preserves entered credentials while editing role-specific subkey plans", async ({ page }) => {
  await mockLifecycle(page, true, true); await page.goto("/"); await page.locator('[data-page="identities"]').click();
  await page.locator("#name").fill("Advanced User"); await page.locator("#email").fill("advanced@example.invalid"); await page.locator("#password").fill("advanced UI passphrase"); await page.locator("#confirm").fill("advanced UI passphrase");
  await page.locator("#advanced-generation").check(); await expect(page.locator("#simple-generation-settings")).toBeHidden();
  await page.locator("#advanced-comment").fill("Team"); await page.locator("#advanced-primary").selectOption("nistp384"); await page.locator("#advanced-primary-expiry").fill("2y");
  await page.locator("#advanced-subkey-0").selectOption("nistp384"); await page.locator("#advanced-subkey-expiry-1").fill("3m");
  await page.locator("#advanced-add-subkey").click(); await page.locator("#advanced-subkey-2").selectOption("ed448");
  await page.locator('[data-advanced-usage="2"][value="authenticate"]').check(); await page.locator('[data-advanced-usage="2"][value="sign"]').uncheck(); await page.locator("#advanced-subkey-expiry-2").fill("0");
  await expect(page.locator("#password")).toHaveValue("advanced UI passphrase"); await expect(page.locator("#name")).toHaveValue("Advanced User");
  await page.locator('#generate-form button[type="submit"]').click();
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.find((request: any) => request.kind === "keys" && request.operation.op === "generate")?.operation)).toMatchObject({ password: "advanced UI passphrase", plan: { name: "Advanced User", email: "advanced@example.invalid", comment: "Team", primary_algorithm: "nistp384", primary_sign: false, primary_expiry: "2y", subkeys: [{ algorithm: "nistp384", usages: ["encrypt"], expiry: "1y" }, { algorithm: "ed25519", usages: ["sign"], expiry: "3m" }, { algorithm: "ed448", usages: ["authenticate"], expiry: "0" }] } });
  await expect(page.locator("#advanced-generation-result")).toContainText("C".repeat(40)); await expect(page.locator("#password")).toHaveValue("");
});

test("photo attributes preview safely and use exact UID hashes for export revocation and deletion", async ({ page }) => {
  await mockLifecycle(page, true, true); await page.goto("/"); await page.locator('[data-page="identities"]').click(); await page.locator("#selected-key").selectOption("C".repeat(40));
  await page.locator("#management-password").fill("photo UI passphrase"); await page.locator("#photo-add").click();
  await expect(page.locator(".certificate-photo")).toHaveJSProperty("naturalWidth", 2); await expect(page.locator("#management-password")).toHaveValue("");
  await page.locator("#photo-export").click(); await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.find((request: any) => request.operation?.op === "export_photo")?.operation)).toMatchObject({ fingerprint: "C".repeat(40), uid_hash: "4".repeat(40) });
  await page.locator("#photo-revoke").click(); await expect(page.locator("#status")).toContainText("confirmation");
  await page.locator("#confirm-key-change").check(); await page.locator("#photo-revoke").click();
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.filter((request: any) => request.operation?.op === "manage_photo").at(-1)?.operation)).toMatchObject({ action: "revoke", confirmed: true, uid_hash: "4".repeat(40) });
  await page.locator("#confirm-key-change").check(); await page.locator("#photo-delete").click(); await expect(page.locator(".certificate-photo")).toHaveCount(0);
  await expect(page.locator(".uid-card").first()).toContainText("Alice");
});

test("selected private subkey exports exclude the primary selector and physical deletion is confirmed", async ({ page }) => {
  await mockLifecycle(page, true, true); await page.goto("/"); await page.locator('[data-page="identities"]').click(); await page.locator("#selected-key").selectOption("C".repeat(40));
  await expect(page.locator('.subkey-export-check[value="' + "C".repeat(40) + '"]')).toHaveCount(0);
  await page.locator(".subkey-export-check").check(); await page.locator("#management-password").fill("private subkey export phrase"); await page.locator("#subkey-export-private").click();
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.find((request: any) => request.operation?.op === "export_subkeys")?.operation)).toMatchObject({ targets: ["D".repeat(40)], fingerprint: "C".repeat(40), private: true, armor: true, password: "private subkey export phrase" });
  await page.locator("#delete-subkey").click(); await expect(page.locator("#status")).toContainText("confirmation");
  await page.locator("#confirm-key-change").check(); await page.locator("#delete-subkey").click();
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.filter((request: any) => request.operation?.op === "delete_subkey").at(-1)?.operation)).toMatchObject({ target: "D".repeat(40), scope: "both", confirmed: true });
  await expect(page.locator(".subkey-export-check")).toHaveCount(0); await expect(page.locator("#key-management")).toContainText("C".repeat(40));
});

test("collective exports and expiry changes retain per-key failures and explicit selections", async ({ page }) => {
  await mockLifecycle(page, true, true); await page.goto("/"); await page.locator('[data-page="identities"]').click();
  await page.locator('.mark-key[value="' + "C".repeat(40) + '"]').check(); await page.locator('.mark-key[value="' + "F".repeat(40) + '"]').check();
  await page.locator("#bulk-key-password").fill("batch private phrase"); await page.locator("#bulk-export-private").click();
  await expect(page.locator("#key-batch-report")).toContainText("Réussites: 1"); await expect(page.locator("#key-batch-report")).toContainText("Échecs: 1"); await expect(page.locator("#key-batch-report")).toContainText("public-only certificate");
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.find((request: any) => request.operation?.op === "batch")?.operation)).toMatchObject({ password: "batch private phrase", action: { op: "export", fingerprints: ["C".repeat(40), "F".repeat(40)], private: true, directory: "/tmp/exports", armor: true, mode: "full" } });
  await page.locator("#bulk-key-expiry").fill("3y"); await page.locator("#bulk-include-subkeys").check(); await page.locator("#bulk-key-expiry-apply").click();
  await expect.poll(() => page.evaluate(() => (window as any).lifecycleRequests.filter((request: any) => request.operation?.op === "batch").at(-1)?.operation.action)).toMatchObject({ op: "set_expiry", expiry: "3y", include_subkeys: true });
  await expect(page.locator("#key-batch-report")).toContainText("D".repeat(40)); await expect(page.locator("#bulk-key-password")).toHaveValue("");
});

test("key lifecycle uses exact targets, confirmation and refreshes details after changes", async ({ page }) => {
  await mockLifecycle(page, true);
  const fingerprint = "C".repeat(40);
  const subkey = "D".repeat(40);
  const lastOperation = () => page.evaluate(() => (window as unknown as { lifecycleRequests: { operation?: unknown }[] }).lifecycleRequests.at(-1)?.operation);
  await page.goto("/");
  await page.locator(".recipient-check").check();
  await page.locator("#signer").selectOption(fingerprint);
  await page.locator('[data-page="identities"]').click();
  await page.locator("#selected-key").selectOption(fingerprint);
  await expect(page.locator("#key-management")).toContainText("v4");
  await expect(page.locator("#key-management")).toContainText("Work <script>unsafe</script>");
  await expect(page.locator("#key-management script")).toHaveCount(0);
  await expect(page.locator("#key-management")).toContainText("Non vérifiée ici");
  await page.locator("#expiry-target").selectOption(subkey);
  await page.locator("#key-expiry").selectOption("custom");
  await page.locator("#key-date").fill("2034-09-12");
  await page.locator("#expiry-form button").click();
  await expect.poll(lastOperation).toMatchObject({ op: "set_expiry", target: subkey, expiry: "2034-09-12" });
  await page.locator("#managed-uid").selectOption("2".repeat(40));
  await page.locator("#uid-primary").click();
  await expect.poll(lastOperation).toMatchObject({ op: "set_primary_uid", uid_hash: "2".repeat(40) });
  await page.locator("#uid-name").fill("Aɣurzil");
  await page.locator("#uid-email").fill("agurzil@example.invalid");
  await page.locator("#add-uid-form button").click();
  await expect(page.locator(".uid-card")).toHaveCount(3);
  await page.locator("#revocation-target").selectOption(subkey);
  const countBefore = await page.evaluate(() => (window as unknown as { lifecycleRequests: unknown[] }).lifecycleRequests.length);
  await page.locator("#revoke-target").click();
  await expect(page.locator("#status")).toContainText("Cochez la confirmation");
  expect(await page.evaluate(() => (window as unknown as { lifecycleRequests: unknown[] }).lifecycleRequests.length)).toBe(countBefore);
  await page.locator("#confirm-key-change").check();
  await page.locator("#revoke-target").click();
  await expect.poll(lastOperation).toMatchObject({ op: "revoke_subkey", target: subkey, confirmed: true });
  await expect(page.locator("#confirm-key-change")).not.toBeChecked();
  await page.locator("#management-password").fill("old lifecycle passphrase");
  await page.locator("#management-new-password").fill("new lifecycle passphrase");
  await page.locator("#management-confirm-password").fill("different lifecycle passphrase");
  await page.locator("#passphrase-form button").click();
  await expect(page.locator("#status")).toContainText("ne correspondent pas");
  await page.locator("#management-confirm-password").fill("new lifecycle passphrase");
  await page.locator("#passphrase-form button").click();
  await expect.poll(lastOperation).toMatchObject({ op: "change_passphrase", target: null });
  await expect(page.locator("#management-password")).toHaveValue("");
  await expect(page.locator("#management-new-password")).toHaveValue("");
  await page.locator("#save-revocation").click();
  await expect(page.locator("#status")).toContainText("Fichier créé");
  await expect(page.locator("#add-uid-form button")).toBeEnabled();
  await page.locator("#confirm-key-change").check();
  await page.locator("#import-revocation").click();
  await expect(page.locator("#add-uid-form button")).toBeDisabled();
  await page.locator("#confirm-key-change").check();
  await page.locator("#delete-key").click();
  await expect.poll(lastOperation).toMatchObject({ op: "delete_key", scope: "both", confirmed: true });
  await expect(page.locator("#selected-key")).toHaveCount(0);
  await page.locator('[data-page="workspace"]').click();
  await expect(page.locator(".recipient-check")).toHaveCount(0);
  await expect(page.locator("#signer")).toHaveValue("");
});

test("public-only keys expose details but cannot modify private certification material", async ({ page }) => {
  await mockLifecycle(page, false);
  await page.goto("/");
  await page.locator('[data-page="identities"]').click();
  await page.locator("#selected-key").selectOption("C".repeat(40));
  await expect(page.locator("#uid-name")).toBeDisabled();
  await expect(page.locator("#expiry-form button")).toBeDisabled();
  await expect(page.locator("#passphrase-form button")).toBeDisabled();
  await expect(page.locator("#delete-scope")).toHaveValue("public");
  await expect(page.locator("#import-revocation")).toBeEnabled();
  await page.locator("#language").selectOption("kab");
  await expect(page.locator("#key-management")).toContainText("Asefrek n tsarut OpenPGP");
  await expect(page.locator("#key-management")).toContainText("Tazayazt kan");
  await expect(page.locator("#uid-name")).toBeDisabled();
});

test("onboarding wizard guides through 4 animated steps in fr, en, kab and persists dismissal", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("#onboarding-banner")).toBeVisible();
  await page.locator("#onboarding-open").click();
  await expect(page.locator("#onboarding-wizard")).toBeVisible();
  await expect(page.locator(".ob-stage")).toHaveAttribute("data-ob-step", "1");
  await expect(page.locator("#onboarding-wizard svg.ob-svg")).toBeVisible();
  await expect(page.locator("#onboarding-wizard")).toContainText("1. Clé publique & clé privée : le principe");

  await page.locator("#language").selectOption("en");
  await expect(page.locator("#onboarding-wizard")).toContainText("1. Public key & private key: how it works");

  await page.locator("#language").selectOption("kab");
  await expect(page.locator("#onboarding-wizard")).toContainText("1. Tasarut tazayazt d tsarut tusligt : amek iteddu");

  await page.locator("#language").selectOption("fr");
  await page.locator("#onboarding-next").click();
  await expect(page.locator(".ob-stage")).toHaveAttribute("data-ob-step", "2");
  await expect(page.locator("#onboarding-wizard svg.ob-svg")).toBeVisible();
  await expect(page.locator("#onboarding-go-keys")).toBeVisible();

  await page.locator("#onboarding-next").click();
  await expect(page.locator(".ob-stage")).toHaveAttribute("data-ob-step", "3");
  await expect(page.locator("#onboarding-wizard svg.ob-svg")).toBeVisible();

  await page.locator("#onboarding-next").click();
  await expect(page.locator(".ob-stage")).toHaveAttribute("data-ob-step", "4");
  await expect(page.locator("#onboarding-wizard svg.ob-svg")).toBeVisible();
  await expect(page.locator("#onboarding-finish-simple")).toBeVisible();
  await expect(page.locator("#onboarding-finish-advanced")).toBeVisible();

  await page.locator("#onboarding-finish-simple").click();
  await expect(page.locator("#onboarding-wizard")).toHaveCount(0);
  await expect(page.locator("#onboarding-banner")).toHaveCount(0);
  await expect(page.locator("html")).toHaveAttribute("data-view", "simple");

  await page.reload();
  await expect(page.locator("#onboarding-banner")).toHaveCount(0);
  await page.locator("#open-onboarding").click();
  await expect(page.locator("#onboarding-wizard")).toBeVisible();
  await expect(page.locator(".ob-stage")).toHaveAttribute("data-ob-step", "1");
});

test("encrypted multi-device sync saves config, pushes, inspects conflicts with XSS escaping, and pulls", async ({ page }) => {
  await mockKeyservers(page);
  await page.addInitScript(() => {
    const globals = window as unknown as { requests: Record<string, any>[]; __TAURI_INTERNALS__: { invoke: (command: string, args: { request: Record<string, any> }) => Promise<any> } };
    const invoke = globals.__TAURI_INTERNALS__.invoke;
    let config = {
      transport: "folder", folder_path: "", webdav_url: "", webdav_username: "",
      device_id: "dev1", device_name: "ThinkPad", include_private: true, include_application: true,
      sequence: 0, last_sync_at: null as number | null, last_sync_digest: null as string | null, last_sync_device: null as string | null,
    };
    globals.__TAURI_INTERNALS__.invoke = async (command, args) => {
      const request = args.request;
      if (request.kind !== "sync") return invoke(command, args);
      globals.requests.push(structuredClone(request));
      const op = request.operation;
      if (op.op === "get_config") return { config };
      if (op.op === "save_config") {
        config = { ...config, transport: op.transport, folder_path: op.folder_path, webdav_url: op.webdav_url, webdav_username: op.webdav_username, device_name: op.device_name, include_private: op.include_private, include_application: op.include_application };
        return { config };
      }
      if (op.op === "push") {
        config = { ...config, sequence: config.sequence + 1, last_sync_at: 1795865000, last_sync_digest: "d".repeat(64), last_sync_device: config.device_name };
        return {
          config,
          remote: { device_id: "dev1", device_name: config.device_name, profile_name: "Default", sequence: config.sequence, updated_at: 1795865000, payload_digest: "d".repeat(64), size_bytes: 4096 },
          summary: { application: true, name: "Default", created_at: 1795865000, includes_private: true, openpgp: 2, openpgp_private: 1, pq: 0, pq_private: 0, groups: 1, categories: 1, revocations: 0, unavailable_private_parts: 0, digest: "d".repeat(64), rpgp: 0, rpgp_private: 0 },
        };
      }
      if (op.op === "inspect") {
        return {
          remote: { device_id: "dev2", device_name: "Phone <script>xss</script>", profile_name: "Work <script>bad</script>", sequence: 2, updated_at: 1795865500, payload_digest: "e".repeat(64), size_bytes: 8192 },
          summary: { application: true, name: "Work", created_at: 1795865500, includes_private: true, openpgp: 3, openpgp_private: 1, pq: 1, pq_private: 1, groups: 2, categories: 1, revocations: 0, unavailable_private_parts: 0, digest: "e".repeat(64), rpgp: 0, rpgp_private: 0 },
          conflict: "conflict",
        };
      }
      const state = await invoke(command, { request: { kind: "bootstrap" } });
      return { ...state, sync_config: { ...config, sequence: 2, last_sync_digest: "e".repeat(64) } };
    };
  });

  await page.goto("/");
  await page.locator('[data-page="workspaceProfiles"]').click();
  await expect(page.locator("#sync-panel")).toBeVisible();

  await page.locator("#sync-folder-path").fill("/home/user/Syncthing/Azrem");
  await page.locator("#sync-device-name").fill("Fedora-Workstation");
  await page.locator("#sync-config-form button[type='submit']").click();
  await expect(page.locator("#status")).toContainText("Configuration de synchronisation enregistrée");

  await page.locator("#sync-passphrase").fill("short");
  await page.locator("#sync-push").click();
  await expect(page.locator("#status")).toContainText("12 caractères");

  await page.locator("#sync-passphrase").fill("very-strong-sync-passphrase-2026");
  await page.locator("#sync-push").click();
  await expect(page.locator("#status")).toContainText("Archive chiffrée envoyée");
  await expect(page.locator("#sync-panel")).toContainText("Fedora-Workstation");

  await page.locator("#sync-passphrase").fill("very-strong-sync-passphrase-2026");
  await page.locator("#sync-inspect").click();
  await expect(page.locator("#sync-inspect-result")).toBeVisible();
  await expect(page.locator("#sync-inspect-result")).toContainText("Conflit détecté");
  await expect(page.locator("#sync-inspect-result")).toContainText("Phone <script>xss</script>");
  await expect(page.locator("#sync-inspect-result script")).toHaveCount(0);

  await page.locator("#sync-passphrase").fill("very-strong-sync-passphrase-2026");
  await page.locator("#sync-pull").click();
  await expect(page.locator("#status")).toContainText("Profil synchronisé restauré");
  await expect(page.locator("#sync-inspect-result")).toHaveCount(0);

  await page.locator("#language").selectOption("kab");
  await expect(page.locator("#sync-panel")).toContainText("Amtawi s uwgelhen gar yibenkan");
});

test("simple view exposes collapsible symmetric passphrase encryption drawer in fr, en, kab", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator("html")).toHaveAttribute("data-view", "simple");
  const drawer = page.locator("#simple-symmetric-drawer");
  await expect(drawer).toBeVisible();
  await expect(drawer).not.toHaveAttribute("open", "");
  await drawer.locator("summary").click();
  await expect(page.locator("#operation-password")).toBeVisible();
  await expect(page.locator("#symmetric-confirm")).toBeVisible();
  await expect(drawer.locator('[data-action="encrypt_symmetric"]')).toBeVisible();
  await page.locator("#language").selectOption("kab");
  await expect(drawer.locator("summary")).toContainText("Wgelhen s tefyirt tuffirt (war tasarut)");
});

test("Azrem starts in Post-Quantum mode by default with symmetric drawer and warns on OpenPGP legacy switch", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator('[data-mode="pq"]')).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator('[data-mode="openpgp"]')).toHaveAttribute("aria-pressed", "false");
  await expect(page.locator(".notice.quantum")).toContainText("FrodoKEM-1344");
  await expect(page.locator("#simple-symmetric-drawer")).toBeVisible();
  await page.locator('[data-mode="openpgp"]').click();
  await expect(page.locator('[data-mode="openpgp"]')).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator(".notice")).toContainText("CNSA 2.0");
  await page.reload();
  await expect(page.locator('[data-mode="openpgp"]')).toHaveAttribute("aria-pressed", "true");
});
