use crate::scanner::classify_target;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

pub fn is_watchable_create_or_modify(event: &Event) -> Option<PathBuf> {
    match event.kind {
        EventKind::Create(_) | EventKind::Modify(_) => event
            .paths
            .iter()
            .find(|p| classify_target(p).is_some())
            .cloned(),
        _ => None,
    }
}

pub fn watch_directory_blocking<F>(dir: &Path, mut on_suspicious_file: F) -> notify::Result<()>
where
    F: FnMut(&Path),
{
    let (tx, rx) = channel();
    let mut watcher = RecommendedWatcher::new(tx, Config::default())?;
    watcher.watch(dir, RecursiveMode::NonRecursive)?;

    let mut recent: HashMap<PathBuf, Instant> = HashMap::new();
    let dedupe_window = Duration::from_secs(4);

    for res in rx {
        if let Ok(event) = res {
            if let Some(path) = is_watchable_create_or_modify(&event) {
                let now = Instant::now();
                recent.retain(|_, ts| now.duration_since(*ts) < dedupe_window);
                if !recent.contains_key(&path) && path.exists() {
                    recent.insert(path.clone(), now);
                    on_suspicious_file(&path);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use notify::event::CreateKind;

    #[test]
    fn filters_notify_events_for_suspicious_files() {
        let evt_exe = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\factura_noviembre.exe"));
        assert!(is_watchable_create_or_modify(&evt_exe).is_some());

        let evt_pdf = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\contrato_js.pdf"));
        assert!(is_watchable_create_or_modify(&evt_pdf).is_some());

        let evt_txt = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\notas.txt"));
        assert!(is_watchable_create_or_modify(&evt_txt).is_none());

        let evt_sanitized = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\contrato_js_sanitized.pdf"));
        assert!(is_watchable_create_or_modify(&evt_sanitized).is_none());
    }
}
