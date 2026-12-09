//! The deferral tail merge's aggregation provers, built once per process.
//!
//! The deferral SDK is `!Send + !Sync`, so its provers live on one dedicated
//! thread and every merge's proving runs there. They are built on the first
//! merge and kept for the process lifetime, so their proving keys stay on the
//! GPU between merges; a worker that never merges never builds them.

use crossbeam::channel::{bounded, unbounded, Sender};
use openvm_sdk_config::SdkVmConfig;
use sdk_v2::keygen::SdkCachedProvingKey;
use sdk_v2::prover::{AggProver, DeferralAggProver};
use sdk_v2::Sdk;
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, OnceLock};
use std::time::Instant;
use tracing::{error, info};

pub struct DeferralProvers {
    pub agg_prover: Arc<AggProver>,
    pub def_prover: Arc<DeferralAggProver>,
}

type Job = Box<dyn FnOnce(&mut Option<DeferralProvers>) + Send>;

/// Run `f` on the deferral prover thread, building the provers from
/// `cached_pk` first if needed, and block until it returns. A panic in `f`
/// drops the provers and resumes on the calling thread.
pub fn run<R: Send + 'static>(
    cached_pk: &Arc<SdkCachedProvingKey<SdkVmConfig>>,
    f: impl FnOnce(&DeferralProvers) -> eyre::Result<R> + Send + 'static,
) -> eyre::Result<R> {
    static JOBS: OnceLock<Sender<Job>> = OnceLock::new();
    let jobs = JOBS.get_or_init(|| {
        let (job_sender, job_receiver) = unbounded::<Job>();
        std::thread::Builder::new()
            .name("deferral-provers".to_string())
            .spawn(move || {
                let mut provers = None;
                for job in job_receiver {
                    job(&mut provers);
                }
            })
            .expect("failed to spawn the deferral prover thread");
        job_sender
    });

    let cached_pk = cached_pk.clone();
    let (result_sender, result_receiver) = bounded(1);
    let job: Job = Box::new(move |provers: &mut Option<DeferralProvers>| {
        let result = catch_unwind(AssertUnwindSafe(|| {
            if provers.is_none() {
                *provers = Some(build(&cached_pk)?);
            }
            f(provers.as_ref().expect("built above"))
        }));
        // The job's panic is the one reported, even if dropping the provers panics too.
        if result.is_err() && catch_unwind(AssertUnwindSafe(|| drop(provers.take()))).is_err() {
            error!("dropping the deferral provers after a panic also panicked");
        }
        let _ = result_sender.send(result);
    });
    jobs.send(job)
        .map_err(|_| eyre::eyre!("deferral prover thread has exited"))?;
    match result_receiver.recv() {
        Ok(Ok(result)) => result,
        Ok(Err(panic)) => resume_unwind(panic),
        Err(_) => Err(eyre::eyre!("deferral prover thread dropped the job")),
    }
}

fn build(cached_pk: &SdkCachedProvingKey<SdkVmConfig>) -> eyre::Result<DeferralProvers> {
    info!("Building deferral provers from cached_pk");
    let start = Instant::now();
    let sdk = Sdk::from_deferral_cached_proving_key(cached_pk.clone())
        .map_err(|e| eyre::eyre!("Sdk::from_deferral_cached_proving_key failed: {}", e))?;
    let provers = DeferralProvers {
        agg_prover: sdk.agg_prover(),
        def_prover: sdk
            .deferral_agg_prover()
            .ok_or_else(|| eyre::eyre!("Reconstructed deferral SDK has no deferral prover"))?,
    };
    info!(
        "Built deferral provers in {}ms",
        start.elapsed().as_millis()
    );
    Ok(provers)
}
