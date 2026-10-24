import license from "@fontsource/roboto/LICENSE?raw";
import noto from "@fontsource/noto-sans/LICENSE?raw";
import atkinson from "@fontsource/atkinson-hyperlegible/LICENSE?raw";
import plexSans from "@fontsource/ibm-plex-sans/LICENSE?raw";
import plexMono from "@fontsource/ibm-plex-mono/LICENSE?raw";
import type {Messages} from "./i18n";
import {escapeHtml as escape} from "./key-list";
export function fontNoticeHtml(m:Messages){return `<details class="font-license"><summary>${escape(m.fontLicense)}</summary>${[["Roboto",license],["Noto Sans",noto],["Atkinson Hyperlegible",atkinson],["IBM Plex Sans",plexSans],["IBM Plex Mono",plexMono]].map(([name,text])=>`<h3>${escape(name)}</h3><pre>${escape(text)}</pre>`).join("")}</details>`;}
