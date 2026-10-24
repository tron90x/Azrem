use super::*;
use serde_json::json;
fn fixture(script: &str) -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("module.py"), script).unwrap();
    let manifest = json!({"kind":"azrem-application-module","api_version":1,"id":"example","version":"1.0","name":"Example","description":"Test module","program":"/usr/bin/python3","arguments":["module.py"],"capabilities":["document_read"],"actions":[{"id":"inspect","label":"Inspect","context":"document","requires":["document_read"],"allow_apply":true,"fields":[{"type":"integer","id":"count","label":"Count","default":2,"min":1,"max":5}]}]});
    let path = root.path().join("module.json");
    std::fs::write(&path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    (root, path)
}
const GOOD: &str = r#"import json,sys
hello=json.loads(sys.stdin.readline())
assert hello['api_versions']==[1]
print(json.dumps(dict(type='hello',api_version=1,module_id='example',version='1.0',actions=['inspect'])),flush=True)
for line in sys.stdin:
 r=json.loads(line)
 assert set(r['context'])=={'document'}
 print(json.dumps(dict(type='progress',request_id='invoke',phase='inspect',done=1,total=1)),flush=True)
 print(json.dumps(dict(type='result',request_id='invoke',output=dict(panels=[dict(type='text',title='Result',text=r['context']['document']['text'],apply_input=True)]))),flush=True)
"#;
fn context() -> Context {
    Context {
        profile_id: "default".into(),
        profile_name: "Personal".into(),
        document: Some(Document {
            id: 7,
            text: "sensitive <input>".into(),
        }),
        selection: vec![],
    }
}
#[test]
fn negotiation_permissions_context_and_registry() {
    let (root, path) = fixture(GOOD);
    let control = Control::default();
    let mut entry = Entry::probe(&path, &control).unwrap();
    assert!(!entry.enabled);
    assert!(entry
        .invoke("inspect", &Map::new(), context(), &control)
        .is_err());
    entry.enabled = true;
    assert!(entry
        .invoke("inspect", &Map::new(), context(), &control)
        .is_err());
    entry.grants = vec![Capability::DocumentRead];
    let result = entry
        .invoke("inspect", &Map::new(), context(), &control)
        .unwrap();
    assert_eq!(result.target.unwrap().document_id, 7);
    assert_eq!(control.progress().units_done, Some(1));
    assert!(matches!(&result.output.panels[0],Panel::Text{text,..}if text=="sensitive <input>"));
    assert!(entry
        .invoke(
            "inspect",
            json!({"count":9}).as_object().unwrap(),
            context(),
            &control
        )
        .is_err());
    assert!(entry
        .invoke(
            "inspect",
            json!({"unexpected":1}).as_object().unwrap(),
            context(),
            &control
        )
        .is_err());
    let registry_path = root.path().join("modules.json");
    let mut registry = Registry::load(&registry_path).unwrap();
    registry.modules.push(entry.clone());
    registry.save(&registry_path).unwrap();
    assert_eq!(Registry::load(&registry_path).unwrap().revision, 1);
    let rechecked = entry.recheck(&Control::default()).unwrap();
    assert!(!rechecked.enabled);
    assert!(rechecked.grants.is_empty());
    std::fs::write(root.path().join("module.py"), format!("{GOOD}\n# changed")).unwrap();
    assert!(entry
        .invoke("inspect", &Map::new(), context(), &control)
        .is_err());
}
#[test]
fn rejects_bad_negotiation_and_malformed_events() {
    for script in ["print('not json')", "print('{\"type\":\"hello\",\"api_version\":2,\"module_id\":\"example\",\"version\":\"1.0\",\"actions\":[\"inspect\"]}')", "print('{}',end='')"]{let(_root,path)=fixture(script);assert!(Entry::probe(&path,&Control::default()).is_err());}
}
#[test]
fn rejects_duplicate_results_invalid_progress_and_crashes() {
    for suffix in ["print(json.dumps(dict(type='result',request_id='invoke',output=dict(panels=[]))))", "print(json.dumps(dict(type='progress',request_id='invoke',phase='inspect',done=2,total=1)))", "sys.exit(7)"]{let script=format!("{GOOD}\nif 'r' in globals():\n {suffix}\n");let(_root,path)=fixture(&script);let mut entry=Entry::probe(&path,&Control::default()).unwrap();entry.enabled=true;entry.grants=vec![Capability::DocumentRead];assert!(entry.invoke("inspect",&Map::new(),context(),&Control::default()).is_err());}
}
#[test]
fn cancellation_interrupts_a_silent_module() {
    let (_root, path) = fixture("import time\ntime.sleep(60)\n");
    let control = std::sync::Arc::new(Control::default());
    let copy = control.clone();
    let worker = std::thread::spawn(move || Entry::probe(&path, &copy));
    std::thread::sleep(std::time::Duration::from_millis(100));
    let start = std::time::Instant::now();
    control.cancel();
    assert!(worker.join().unwrap().is_err());
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}
#[test]
fn reference_module_forms_and_contexts() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging/extensions/text-tools/module.json");
    let mut entry = Entry::probe(&path, &Control::default()).unwrap();
    entry.enabled = true;
    entry.grants = entry.manifest.capabilities.clone();
    let values = json!({"case":"upper","prefix":"> ","numbered":true,"limit":1});
    let result = entry
        .invoke(
            "transform",
            values.as_object().unwrap(),
            context(),
            &Control::default(),
        )
        .unwrap();
    assert!(
        matches!(&result.output.panels[0],Panel::Text{text,apply_input:true,..}if text=="> 1. SENSITIVE <INPUT>")
    );
    let result = entry
        .invoke("profile", &Map::new(), context(), &Control::default())
        .unwrap();
    assert!(result.target.is_none());
    assert!(matches!(&result.output.panels[0],Panel::Text{text,..}if text=="default"));
    let mut context = context();
    context.selection.push(PublicKey {
        fingerprint: "A".repeat(40),
        user_ids: vec!["Public identity".into()],
        algorithm: "Ed25519".into(),
    });
    let result = entry
        .invoke("keys", &Map::new(), context, &Control::default())
        .unwrap();
    assert!(matches!(&result.output.panels[0],Panel::Table{rows,..}if rows.len()==1));
}
#[test]
fn never_sends_invocation_before_successful_negotiation() {
    let (root, path) = fixture(GOOD);
    let marker = root.path().join("observed.json");
    let script = format!(
        r#"import json,sys,select,pathlib
marker=pathlib.Path({})
hello=json.loads(sys.stdin.readline())
previous=marker.exists()
data=sys.stdin.readline() if select.select([sys.stdin],[],[],0.15)[0] else ''
marker.write_text(json.dumps(dict(data=data)))
print(json.dumps(dict(type='hello',api_version=2 if previous else 1,module_id='example',version='1.0',actions=['inspect'])),flush=True)
"#,
        serde_json::to_string(marker.to_str().unwrap()).unwrap()
    );
    std::fs::write(root.path().join("module.py"), script).unwrap();
    let mut entry = Entry::probe(&path, &Control::default()).unwrap();
    entry.enabled = true;
    entry.grants = vec![Capability::DocumentRead];
    assert!(entry
        .invoke("inspect", &Map::new(), context(), &Control::default())
        .is_err());
    let observed: Value = serde_json::from_slice(&std::fs::read(marker).unwrap()).unwrap();
    assert_eq!(observed["data"], "");
}
#[test]
fn panel_permissions_and_limits_are_enforced() {
    let (_root, path) = fixture(GOOD);
    let entry = Entry::probe(&path, &Control::default()).unwrap();
    let mut action = entry.manifest.actions[0].clone();
    action.allow_apply = false;
    assert!(Output {
        panels: vec![Panel::Text {
            title: "Result".into(),
            text: "content".into(),
            apply_input: true
        }]
    }
    .validate(&action)
    .is_err());
    assert!(Output {
        panels: vec![Panel::Table {
            title: "Result".into(),
            columns: vec!["one".into()],
            rows: vec![vec!["one".into(), "extra".into()]]
        }]
    }
    .validate(&action)
    .is_err());
    assert!(Output {
        panels: vec![Panel::Text {
            title: "Result".into(),
            text: "x".repeat(512 * 1024 + 1),
            apply_input: false
        }]
    }
    .validate(&action)
    .is_err());
}
