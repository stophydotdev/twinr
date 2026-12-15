use pyo3::prelude::*;

/// The client hints each origin asked for with `accept-ch`, shared by the sessions given it as
/// `hint_memory`.
#[pyclass(module = "twinr", frozen)]
#[derive(Default)]
pub(crate) struct HintMemory {
    pub(crate) inner: twinr::HintMemory,
}

#[pymethods]
impl HintMemory {
    #[new]
    fn new() -> Self {
        Self::default()
    }

    fn __len__(&self) -> usize {
        self.inner.len()
    }
}
