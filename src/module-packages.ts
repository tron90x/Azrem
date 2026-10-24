import {escapeHtml as escape} from "./key-list";
import type {Messages} from "./i18n";
import type {ModuleRegistry,ModuleCapability} from "./application-modules";
export type Publisher={key:string;fingerprint:string;label:string;enabled:boolean;generation:number};
export type PublisherStore={revision:number;publishers:Publisher[]};
export type ManagedRelease={package_sha256:string;publisher:string;sequence:number;version:string};
export type Installation={current:ManagedRelease;previous:ManagedRelease[];highest_release:number;publisher_generation:number};
export type PackagePreview={package_sha256:string;publisher_key:string;publisher_fingerprint:string;module_id:string;module_version:string;release:number;manifest:{name:string;capabilities:ModuleCapability[]};files:{path:string;bytes:number;sha256:string;executable:boolean}[]};
export type PackageUi={path:string;preview:PackagePreview|null;publisherLabel:string};
export const newPackageUi=():PackageUi=>({path:"",preview:null,publisherLabel:""});
export function modulePackagesHtml(registry:ModuleRegistry|undefined,ui:PackageUi,m:Messages,disabled:string){
  const preview=ui.preview,trusted=!!preview&&!!registry?.publishers?.publishers.some(p=>p.enabled&&p.fingerprint===preview.publisher_fingerprint);
  const current=preview&&registry?.modules.find(e=>e.manifest.id===preview.module_id),newer=!current||!!current.installation&&preview!.release>current.installation.highest_release;
  return `<section id="module-packages" class="metadata-card"><h3>${m.modulePackages}</h3><p class="small">${m.modulePackagesPolicy}</p><button id="module-package-browse" class="secondary" ${disabled}>${m.modulePackageInspect}</button><code>${escape(ui.path)}</code>
  ${preview?`<div id="module-package-preview"><h4>${escape(preview.manifest.name)} · ${escape(preview.module_version)} · #${preview.release}</h4><p>${m.modulePackageSignature}</p><p>${m.modulePublisherFingerprint}</p><code>${escape(preview.publisher_fingerprint)}</code><p>SHA-256</p><code>${escape(preview.package_sha256)}</code><p>${m.modulePackageFiles}: ${preview.files.length} · ${preview.files.reduce((total,f)=>total+f.bytes,0)} B</p><p>${m.modulesPermissions}: ${preview.manifest.capabilities.map(escape).join(", ")||"—"}</p>
  ${!trusted?`<label for="module-publisher-label">${m.modulePublisherLabel}</label><input id="module-publisher-label" value="${escape(ui.publisherLabel)}" maxlength="120" ${disabled}><button id="module-publisher-trust" class="secondary" ${disabled}>${m.modulePublisherTrust}</button>`:`<p>${m.modulePublisherTrusted}</p>`}
  <button id="module-package-install" class="primary" ${disabled||(!trusted||!newer?"disabled":"")}>${current?m.modulePackageUpdate:m.modulePackageInstall}</button></div>`:""}
  <h4>${m.modulePublishers}</h4>${(registry?.publishers?.publishers||[]).map(p=>`<article><strong>${escape(p.label)}</strong><code>${escape(p.fingerprint)}</code><button data-publisher-toggle="${escape(p.fingerprint)}" class="quiet" ${disabled}>${p.enabled?m.modulePublisherRevoke:m.modulePublisherTrust}</button></article>`).join("")}
  <button id="module-package-cleanup" class="quiet" ${disabled}>${m.modulePackageCleanup}</button></section>`;
}
