import {test,expect} from "@playwright/test";

test("a failed main bundle leaves a readable startup error instead of an empty view",async({page})=>{
  await page.route("**/src/main.ts",route=>route.abort());
  await page.goto("/");
  await expect(page.locator("#startup-error")).toBeVisible();
  await expect(page.locator("#startup-shell")).toContainText("azrem --diagnostics");
  await expect(page.locator("#startup-shell")).toContainText("azrem --software-rendering --diagnostics");
  await expect(page.locator("#startup-shell")).toHaveAttribute("role","alert");
});

test("the startup shell stays visible while the main module is still loading",async({page})=>{
  let release!:()=>void;
  const blocked=new Promise<void>(resolve=>{release=resolve;});
  await page.route("**/src/main.ts",async route=>{await blocked;await route.continue();});
  await page.goto("/",{waitUntil:"domcontentloaded"});
  await expect(page.locator("#startup-shell")).toBeVisible();
  await expect(page.locator("#startup-shell")).toContainText("Starting");
  release();await expect(page.locator("#startup-shell")).toHaveCount(0);
  await expect(page.locator('[data-page="workspaceProfiles"]')).toBeVisible();
});

test("the desktop receives only a fixed failure stage if main cannot load",async({page})=>{
  await page.addInitScript(()=>{Object.assign(window,{isTauri:true,startupCommands:[],__TAURI_INTERNALS__:{invoke:async(command:string,args:unknown)=>{(window as any).startupCommands.push({command,args});}}});});
  await page.route("**/src/main.ts",route=>route.abort());await page.goto("/");
  await expect.poll(()=>page.evaluate(()=>(window as any).startupCommands)).toEqual([{command:"frontend_failed",args:{}}]);
});
