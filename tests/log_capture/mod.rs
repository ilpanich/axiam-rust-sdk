//! Records what the current thread logs. A `#[tokio::test]` runs its tasks,
//! detached ones included, on the thread of the test.

use std::cell::RefCell;

thread_local! {
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct Fields(String);

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push_str(&format!("{}={:?} ", field.name(), value));
    }
}

struct Recorder;

impl tracing::Subscriber for Recorder {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let metadata = event.metadata();
        let mut fields = Fields(format!("{} {} ", metadata.level(), metadata.target()));
        event.record(&mut fields);
        EVENTS.with(|events| events.borrow_mut().push(fields.0));
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Start recording, with nothing recorded yet for this thread.
pub fn start() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing::subscriber::set_global_default(Recorder).expect("the only subscriber");
    });
    EVENTS.with(|events| events.borrow_mut().clear());
}

/// The events of this SDK recorded by this thread, as `LEVEL target field=value ..`.
pub fn events() -> Vec<String> {
    EVENTS.with(|events| {
        let ours = |e: &&String| {
            e.split(' ')
                .nth(1)
                .is_some_and(|t| t.starts_with("axiam_sdk"))
        };
        events.borrow().iter().filter(ours).cloned().collect()
    })
}
