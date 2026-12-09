use std::path::PathBuf;

pub struct Patcher {
    target: PathBuf,
    out: PathBuf,
}

impl Patcher {
    #[must_use]
    pub fn new(target: impl Into<PathBuf>) -> Self {
        let target = target.into();
        Self {
            target: target.clone(),
            out: target,
        }
    }

    #[must_use]
    pub fn out(mut self, out: impl Into<PathBuf>) -> Self {
        self.out = out.into();
        self
    }

    pub fn apply(mut self) -> Self {
        todo!()
    }

    pub fn sign(mut self) -> Self {
        todo!()
    }
}
