use crate::scanner::is_suspicious_executable;
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::mpsc::channel;

pub fn is_watchable_create_or_modify(event: &Event) -> Option<PathBuf> {
    match event.kind {
        EventKind::Create(_) | EventKind::Modify(_) => event
            .paths
            .iter()
            .find(|p| is_suspicious_executable(p))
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

    for res in rx {
        if let Ok(event) = res {
            if let Some(path) = is_watchable_create_or_modify(&event) {
                on_suspicious_file(&path);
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
        let evt_good = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\factura_noviembre.exe"));
        assert!(is_watchable_create_or_modify(&evt_good).is_some());

        let evt_benign = Event::new(EventKind::Create(CreateKind::File))
            .add_path(PathBuf::from(r"C:\Users\Berny\Downloads\reporte.pdf"));
        assert!(is_watchable_create_or_modify(&evt_benign).is_none());
    }
}
