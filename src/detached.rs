//! CONTRACT.md §9 rule 8: a cancelled caller does not take the refresh with it.

use crate::AxiamError;

/// Run `task` to completion whether or not the caller keeps waiting for it, so
/// that dropping one caller's future never aborts a refresh others share, nor
/// loses the single-use token it rotates.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn run_detached<T: Send + 'static>(
    task: impl Future<Output = Result<T, AxiamError>> + Send + 'static,
) -> Result<T, AxiamError> {
    tokio::spawn(task)
        .await
        .unwrap_or_else(|e| Err(AxiamError::network(format!("background task failed: {e}"))))
}

/// The browser form: the page's event loop runs the task, whose future is not
/// `Send`.
#[cfg(target_arch = "wasm32")]
pub(crate) async fn run_detached<T: 'static>(
    task: impl Future<Output = Result<T, AxiamError>> + 'static,
) -> Result<T, AxiamError> {
    let (send, receive) = tokio::sync::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = send.send(task.await);
    });
    receive
        .await
        .unwrap_or_else(|_| Err(AxiamError::network("background task failed")))
}
