import type {EditorDocument} from "./documents";
import type {Messages} from "./i18n";
import {providerReady,privateProviderKeys,type SopProvider} from "./extensions-panel";
import {escapeHtml as escape} from "./key-list";
export const sopId=(document:EditorDocument)=>document.engine.startsWith("sop:")?document.engine.slice(4):null;
export const sopDocumentReady=(document:EditorDocument,providers:SopProvider[])=>{
  const provider=providers.find(p=>p.id===sopId(document));
  return !!provider&&providerReady(provider)&&!!document.providerBinding&&document.providerBinding===provider.binding;
};
export function editorEngineHtml(document:EditorDocument,providers:SopProvider[],m:Messages,busy:boolean):string {
  const id=sopId(document),known=providers.find(p=>p.id===id);
  return `<section class="panel"><label for="editor-engine">${m.editorEngine}</label><select id="editor-engine" ${busy?"disabled":""}>
    <option value="gnupg" ${document.engine==="gnupg"?"selected":""}>${m.engineGpg}</option><option value="rpgp" ${document.engine==="rpgp"?"selected":""}>${m.engineNative}</option>
    ${providers.map(p=>`<option value="sop:${p.id}" ${id===p.id?"selected":""} ${providerReady(p)&&p.binding?"":"disabled"}>SOP · ${escape(p.name)}</option>`).join("")}
    ${id&&!known?`<option value="${escape(document.engine)}" selected disabled>SOP · ${escape(id)} · ${m.sopUnavailable}</option>`:""}</select>
    <p class="small">${id?(privateProviderKeys(known).length?m.sopDocumentPrivateHelp:m.sopDocumentHelp):m.editorEngineHelp}</p><button id="editor-refresh-engines" class="quiet" ${busy?"disabled":""}>${m.engineRefresh}</button>
    ${id&&!sopDocumentReady(document,providers)?`<p class="notice">${m.sopDocumentUnavailable}</p><button id="editor-provider-bind" class="secondary" ${!busy&&known&&providerReady(known)&&known.binding?"":"disabled"}>${m.sopUseVersion}</button>`:""}
  </section>`;
}
