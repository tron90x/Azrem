import {invoke,isTauri} from "@tauri-apps/api/core";

// Keep this entry independent from application state, fonts and crypto UI.
// A missing/failed main bundle must leave a readable message instead of an empty WebView.
async function report(command:"frontend_ready"|"frontend_failed"){
  if(isTauri())try{await invoke(command);}catch{/* The static startup message remains available if IPC also failed. */}
}
async function start(){
  try{await import("./main");await report("frontend_ready");}
  catch{
    const root=document.getElementById("app");if(!root)return;
    const language=navigator.language.startsWith("kab")?"kab":navigator.language.startsWith("en")?"en":"fr";
    const messages={fr:["L’interface n’a pas pu démarrer.","Relancez Azrem depuis un terminal avec : azrem --diagnostics. Si la fenêtre est noire : azrem --software-rendering --diagnostics."],en:["The interface could not start.","Run Azrem from a terminal: azrem --diagnostics. If the window is black: azrem --software-rendering --diagnostics."],kab:["Agrudem ur yezmir ara ad yekker.","Sker Azrem seg terminal : azrem --diagnostics. Ma yella asfaylu d aberkan : azrem --software-rendering --diagnostics."]}[language];
    const panel=document.createElement("section"),title=document.createElement("h1"),message=document.createElement("p"),help=document.createElement("p");
    panel.id="startup-shell";panel.setAttribute("role","alert");title.textContent="Azrem";message.id="startup-error";message.textContent=messages[0];help.textContent=messages[1];panel.append(title,message,help);root.replaceChildren(panel);
    await report("frontend_failed");
  }
}
void start();
