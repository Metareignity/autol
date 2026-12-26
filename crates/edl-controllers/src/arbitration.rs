use crate::traits::{ArbitrationPolicy, ControllerOutput};

/// Arbitrates between multiple controller proposals competing to modify the same register.
pub fn arbitrate_controller_outputs(
    outputs: &[ControllerOutput],
    policy: ArbitrationPolicy,
    bounds: (i128, i128),
) -> Option<ControllerOutput> {
    if outputs.is_empty() {
        return None;
    }

    match policy {
        ArbitrationPolicy::Priority => {
            // First controller proposal wins
            outputs.first().cloned()
        }
        ArbitrationPolicy::Min => {
            let min_out = outputs.iter().min_by_key(|o| o.clamped_value)?;
            Some(ControllerOutput {
                raw_delta: min_out.raw_delta,
                proposed_value: min_out.proposed_value,
                clamped_value: min_out.clamped_value,
                explanation: format!("Arbitrated[Min]: selected {}", min_out.explanation),
            })
        }
        ArbitrationPolicy::Max => {
            let max_out = outputs.iter().max_by_key(|o| o.clamped_value)?;
            Some(ControllerOutput {
                raw_delta: max_out.raw_delta,
                proposed_value: max_out.proposed_value,
                clamped_value: max_out.clamped_value,
                explanation: format!("Arbitrated[Max]: selected {}", max_out.explanation),
            })
        }
        ArbitrationPolicy::Mean => {
            let sum: i128 = outputs.iter().map(|o| o.clamped_value).sum();
            let avg = sum / outputs.len() as i128;
            let clamped = avg.clamp(bounds.0, bounds.1);
            Some(ControllerOutput {
                raw_delta: (clamped - outputs[0].clamped_value) as f64,
                proposed_value: avg,
                clamped_value: clamped,
                explanation: format!(
                    "Arbitrated[Mean]: averaged {} controllers => clamped={}",
                    outputs.len(),
                    clamped
                ),
            })
        }
    }
}
