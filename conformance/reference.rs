//! Differential oracle for public Kaigi contexts and canonical public columns.
use ff::PrimeField;
use kaigi_zk::{
    Scalar,
    authorization_v1::{
        KaigiAuthorizationActionV1 as Action, KaigiAuthorizationContextV1 as Auth,
        KaigiAuthorizationOutputsV1 as AuthOutputs, KaigiAuthorizationPublicInputsV1 as AuthInputs,
    },
    usage_v1::{
        KaigiUsageContextV1 as Usage, KaigiUsageOutputsV1 as UsageOutputs,
        KaigiUsagePublicInputsV1 as UsageInputs,
    },
};
use std::io::{self, Read};
fn column(kind: u8, d: &[u8]) -> Option<Vec<Scalar>> {
    let bytes = |i| <[u8; 32]>::try_from(&d[i..i + 32]).unwrap();
    let word = |i| u64::from_le_bytes(d[i..i + 8].try_into().unwrap());
    let limbs = |i| std::array::from_fn(|j| word(i + j * 8));
    let fp = |i| Option::<Scalar>::from(Scalar::from_repr(bytes(i)));
    let (network_id, call_id, host_id, pre_roster_root) =
        (bytes(0), limbs(32), limbs(64), bytes(128));
    Some(if kind == 0 {
        let context = Auth {
            network_id,
            call_id,
            host_id,
            pre_roster_root,
            subject_id: limbs(96),
            participation_sequence: word(160),
            action: Action::try_from(word(168)).ok()?,
        };
        context.validate().ok()?;
        AuthInputs {
            context,
            outputs: AuthOutputs {
                commitment: fp(196)?,
                nullifier: fp(228)?,
                authorization: fp(260)?,
            },
        }
        .instance()
        .to_vec()
    } else {
        let context = Usage {
            network_id,
            call_id,
            host_id,
            pre_roster_root,
            segment_index: u32::from_le_bytes(d[176..180].try_into().unwrap()),
            duration_ms: word(180),
            billed_gas: word(188),
        };
        context.validate().ok()?;
        UsageInputs {
            context,
            outputs: UsageOutputs {
                host_commitment: fp(196)?,
                usage_commitment: fp(228)?,
            },
        }
        .instance()
        .to_vec()
    })
}
fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    assert_eq!(data.len() % 293, 0);
    for record in data.chunks_exact(293) {
        if let Some(values) = column(record[0], &record[1..]) {
            for value in values {
                for b in value.to_repr() {
                    print!("{b},");
                }
            }
        }
        println!();
    }
}
