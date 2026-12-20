//! Real profile directory and native capture round-trips.

use super::*;
use mitmora_runtime::sessions::{Kind, SaveAs, SessionScope};
use mitmora_ui::model::FlowScope;

fn profile(root: &std::path::Path) -> AppViewModel {
    let rt = Runtime::build(RuntimeConfig {
        data_dir: Some(root.into()),
        settings_file: Some(root.join("settings.json")),
        ..Default::default()
    })
    .unwrap();
    AppViewModel::new(Arc::new(rt), Arc::new(NoopMcpController))
}

#[test]
fn a_history_hit_opens_in_context_and_favorites_survive_portable_export() {
    let dir = tempfile::tempdir().unwrap();
    let mut vm = profile(dir.path());
    let mut ids = Vec::new();
    for path in ["/first", "/match", "/last"] {
        let mut flow = make_http_flow("history.test", path, 200, "text/plain", "body");
        ids.push(flow.id());
        if let Flow::Http(h) = &mut flow {
            h.timestamp_created = ids.len() as f64;
            h.comment = format!("annotation-{path}");
        }
        vm.runtime().store().upsert(flow);
    }
    vm.reload_all_flows();
    vm.sessions.name = "../local:name".into();
    vm.save_named_session(FlowScope::All);
    vm.poll_sessions();
    assert_eq!(vm.sessions.error, None);
    assert!(vm.sessions.name.is_empty());
    let id = vm.sessions.entries[0].id.clone();
    vm.update_session(id.clone(), true, false);
    vm.poll_sessions();
    drop(vm);

    let mut vm = profile(dir.path());
    vm.open_session_library();
    vm.poll_sessions();
    assert!(vm.sessions.entries[0].flags.favorite);
    vm.sessions.query = "/MATCH".into();
    vm.search_library();
    vm.poll_sessions();
    assert_eq!(vm.sessions.hits.as_ref().unwrap()[0].index, 1);
    assert!(vm.runtime().store().is_empty());
    vm.restore_session(id.clone(), 1);
    vm.poll_sessions();
    assert_eq!(vm.rows.len(), 3);
    assert!(!ids.contains(&vm.selected_flow.unwrap()));
    assert_eq!(vm.draft.comment, "annotation-/match");
    assert_eq!(vm.selected_flow_data().unwrap().timestamp_created(), 2.);
    let path = dir.path().join("favorites.mitm");
    vm.runtime()
        .export_sessions(std::slice::from_ref(&id), &path)
        .unwrap();
    let imported = vm.runtime().import_favorite(&path).unwrap();
    assert!(imported.flags.favorite && !imported.flags.mcp);
    assert_eq!(imported.count, 3);
    assert_eq!(vm.runtime().store().len(), 3);
    assert!(vm.runtime().delete_session("../settings").is_err());
    assert!(dir.path().join("settings.json").exists());
    vm.remove_session(id.clone());
    vm.poll_sessions();
    assert_eq!(vm.sessions.entries.len(), 1);
    assert!(vm.runtime().open_session(&id, 0).is_err());
}

#[test]
fn draft_recovery_keeps_unsent_invalid_input_and_never_persists_bindings() {
    let dir = tempfile::tempdir().unwrap();
    let mut vm = profile(dir.path());
    let flow = make_http_flow("draft.test", "/bob", 200, "text/plain", "body");
    let id = flow.id();
    vm.runtime().store().upsert(flow);
    vm.select_flow(Some(id));
    vm.editing_selected = true;
    vm.draft.req_body.text = "unfinished {{id}}".into();
    vm.templates.variables = "id=sensitive-local".into();
    vm.draft.req_headers = "broken".into();
    vm.flush_recovery();
    assert!(
        vm.runtime()
            .list_sessions(SessionScope::Desktop)
            .unwrap()
            .is_empty()
    );
    vm.recovery.drafts = true;
    vm.persist_preferences();
    vm.select_flow(None);
    vm.flush_recovery();
    drop(vm);

    let mut vm = profile(dir.path());
    assert!(vm.recovery.drafts && !vm.recovery.autosave);
    let entries = vm.runtime().list_sessions(SessionScope::Desktop).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].kind, Kind::Draft);
    assert!(
        vm.runtime()
            .set_session_flags(&entries[0].id, false, true)
            .is_err()
    );
    vm.restore_session(entries[0].id.clone(), 0);
    vm.poll_sessions();
    assert!(vm.editing_selected);
    assert!(vm.templates.variables.is_empty());
    assert_eq!(vm.draft.req_body.text, "unfinished {{id}}");
    assert!(vm.preview_draft(false).is_err());
    vm.draft.req_headers = "X-Test: fixed".into();
    vm.flush_recovery();
    assert_eq!(
        vm.runtime()
            .list_sessions(SessionScope::Desktop)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn auto_replaces_only_its_own_slot_and_corrupt_data_never_partially_imports() {
    let dir = tempfile::tempdir().unwrap();
    let vm = profile(dir.path());
    let rt = vm.runtime();
    for url in ["/a", "/b"] {
        rt.store()
            .upsert(make_http_flow("snap.test", url, 200, "text/plain", "hello"));
        rt.save_session(SaveAs::Autosave, &rt.prepare_export(None))
            .unwrap();
    }
    let items = rt.list_sessions(SessionScope::Desktop).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].count, 2);
    assert!(rt.list_sessions(SessionScope::Mcp).unwrap().is_empty());
    rt.clear();
    let path = dir.path().join("sessions/autosave.session");
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(items[0].bytes - 10)
        .unwrap();
    assert!(rt.open_session("autosave", 0).is_err());
    assert!(rt.store().is_empty());
}

#[test]
fn restoring_a_large_capture_keeps_the_selected_hit_and_reports_the_actual_count() {
    let dir = tempfile::tempdir().unwrap();
    let vm = profile(dir.path());
    let rt = vm.runtime();
    for path in ["/before", "/selected", "/after"] {
        rt.store().upsert(make_http_flow(
            "snapshot.test",
            path,
            200,
            "text/plain",
            "ok",
        ));
    }
    let session = rt
        .save_session(SaveAs::Named("full".into()), &rt.prepare_export(None))
        .unwrap();
    rt.clear();
    rt.store().set_max_flows(1);
    let opened = rt.open_session(&session.id, 1).unwrap();
    assert_eq!((opened.inserted, opened.total), (1, 3));
    let selected = rt.store().get(opened.selected).unwrap();
    assert!(matches!(selected.as_ref(), Flow::Http(h) if &h.request.path[..] == b"/selected"));
    assert_eq!(rt.list_sessions(SessionScope::Desktop).unwrap()[0].count, 3);
}
