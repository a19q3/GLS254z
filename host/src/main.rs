mod crypto;
mod differential;

use std::{
    env, fs,
    hint::black_box,
    io::{BufWriter, Write},
    path::Path,
    sync::{Arc, OnceLock},
    time::Instant,
};

use ckb_testtool::{
    ckb_chain_spec::{
        ChainSpec,
        consensus::{Consensus, TYPE_ID_CODE_HASH},
    },
    ckb_error::Error as CkbError,
    ckb_hash::{blake2b_256, new_blake2b},
    ckb_script::{ScriptVersion, TransactionScriptsVerifier, TxVerifyEnv},
    ckb_types::{
        bytes::Bytes,
        core::{
            Capacity, DepType, EpochNumberWithFraction, HeaderBuilder, ScriptHashType,
            TransactionBuilder, TransactionView,
            cell::{CellMeta, CellMetaBuilder, ResolvedTransaction},
        },
        packed::{CellDep, CellInput, CellOutput, OutPoint, OutPointVec, Script, WitnessArgs},
        prelude::*,
    },
    context::Context,
};
use secp256k1::Secp256k1;

use crypto::{Key, Scheme, key_hash};

const MAX_CYCLES: u64 = 70_000_000;
const MAINNET_EPOCH: u64 = 12_294;
const SAMPLES: usize = 32;
const TIMING_REPEATS: usize = 64;

struct Trial {
    name: &'static str,
    scheme: Scheme,
}

const TRIALS: &[Trial] = &[
    Trial {
        name: "gls254-stock",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-mul",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-square",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-fused",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-point",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-glv",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "gls254-zbc-all",
        scheme: Scheme::Gls,
    },
    Trial {
        name: "jq255e",
        scheme: Scheme::Jq,
    },
    Trial {
        name: "ed25519",
        scheme: Scheme::Ed,
    },
    Trial {
        name: "secp256k1-schnorr",
        scheme: Scheme::Bip340,
    },
    Trial {
        name: "ckb-ecdsa",
        scheme: Scheme::Ckb,
    },
];

fn out_point(tag: u8, index: usize) -> OutPoint {
    OutPoint::new_builder()
        .tx_hash([tag; 32].pack())
        .index(index as u32)
        .build()
}

fn capacity_cell(lock: Script, capacity: u64) -> CellOutput {
    CellOutput::new_builder()
        .capacity(Capacity::bytes(capacity as usize).unwrap())
        .lock(lock)
        .build()
}

fn dep(out_point: OutPoint, dep_type: DepType) -> CellDep {
    CellDep::new_builder()
        .out_point(out_point)
        .dep_type(dep_type)
        .build()
}

fn mainnet_consensus() -> Arc<Consensus> {
    static CONSENSUS: OnceLock<Arc<Consensus>> = OnceLock::new();
    CONSENSUS
        .get_or_init(|| {
            let resource = ckb_resource::Resource::bundled("specs/mainnet.toml".into());
            Arc::new(
                ChainSpec::load_from(&resource)
                    .unwrap()
                    .build_consensus()
                    .unwrap(),
            )
        })
        .clone()
}

fn occupied(cell: CellOutput, data: &[u8]) -> u64 {
    cell.occupied_capacity(Capacity::bytes(data.len()).unwrap())
        .unwrap()
        .as_u64()
}

struct Deployment {
    ctx: Context,
    code: OutPoint,
    deps: Vec<CellDep>,
    code_bytes: usize,
    code_capacity: u64,
    deps_capacity: u64,
    code_data_hash: [u8; 32],
    consensus: Arc<Consensus>,
    env: Arc<TxVerifyEnv>,
}

impl Deployment {
    fn new(elf: Bytes, legacy: bool) -> Self {
        assert!(elf.starts_with(b"\x7fELF\x02\x01"));
        assert_eq!(
            &elf[18..20],
            &243u16.to_le_bytes(),
            "ELF e_machine must be RISC-V"
        );
        let code_bytes = elf.len();
        let code_data_hash = blake2b_256(&elf);
        let mut ctx = Context::new_with_deterministic_rng();
        let consensus = mainnet_consensus();
        let tip = HeaderBuilder::default()
            .number(12_000_000u64)
            .epoch(EpochNumberWithFraction::new(MAINNET_EPOCH, 0, 1))
            .build();
        let env = Arc::new(TxVerifyEnv::new_submit(&tip));
        let (code, deps, deps_capacity) = if legacy {
            assert_eq!(
                code_data_hash,
                ckb_system_scripts::CODE_HASH_SECP256K1_BLAKE160_SIGHASH_ALL
            );
            let genesis = consensus.genesis_block().transactions();
            let code = OutPoint::new_builder()
                .tx_hash(genesis[0].hash())
                .index(1u32)
                .build();
            let group = OutPoint::new_builder()
                .tx_hash(genesis[1].hash())
                .index(0u32)
                .build();
            let group_cell = genesis[1].outputs().get(0).unwrap();
            let group_data = genesis[1].outputs_data().get(0).unwrap().raw_data();
            let mut total = occupied(group_cell.clone(), &group_data);
            ctx.create_cell_with_out_point(group.clone(), group_cell, group_data.clone());
            let points = OutPointVec::from_slice(&group_data).unwrap();
            assert!(points.clone().into_iter().any(|point| point == code));
            for point in points {
                assert_eq!(point.tx_hash(), genesis[0].hash());
                let index = u32::from(point.index()) as usize;
                let cell = genesis[0].outputs().get(index).unwrap();
                let data = genesis[0].outputs_data().get(index).unwrap().raw_data();
                total += occupied(cell.clone(), &data);
                ctx.create_cell_with_out_point(point, cell, data);
            }
            assert_eq!(ctx.get_cell(&code).unwrap().1, elf);
            (code, vec![dep(group, DepType::DepGroup)], total)
        } else {
            // Keep one local Type ID and outpoint across builds so the GLS
            // variants verify byte-identical messages and signatures.
            let point = out_point(0x11, 0);
            let type_id = Script::new_builder()
                .code_hash(TYPE_ID_CODE_HASH.pack())
                .hash_type(ScriptHashType::Type)
                .args([0x66u8; 32].as_slice().pack())
                .build();
            let cell = CellOutput::new_builder()
                .type_(Some(type_id).pack())
                .build();
            let size = occupied(cell.clone(), &elf);
            ctx.create_cell_with_out_point(
                point.clone(),
                cell.as_builder().capacity(size).build(),
                elf,
            );
            (point.clone(), vec![dep(point, DepType::Code)], size)
        };
        let (cell, elf) = ctx.get_cell(&code).unwrap();
        let code_capacity = occupied(cell, &elf);
        Self {
            ctx,
            code,
            deps,
            code_bytes,
            code_capacity,
            deps_capacity,
            code_data_hash,
            consensus,
            env,
        }
    }

    fn cell_meta(&self, point: OutPoint) -> CellMeta {
        let (cell, data) = self.ctx.get_cell(&point).unwrap();
        CellMetaBuilder::from_cell_output(cell, data)
            .out_point(point)
            .build()
    }

    fn verifier(&self, tx: &TransactionView) -> TransactionScriptsVerifier<Context> {
        let mut resolved = ResolvedTransaction {
            transaction: tx.clone(),
            resolved_inputs: tx
                .inputs()
                .into_iter()
                .map(|input| self.cell_meta(input.previous_output()))
                .collect(),
            resolved_cell_deps: Vec::new(),
            resolved_dep_groups: Vec::new(),
        };
        for dep in tx.cell_deps() {
            let cell = self.cell_meta(dep.out_point());
            if dep.dep_type() == DepType::DepGroup.into() {
                let (_, data) = self.ctx.get_cell(&dep.out_point()).unwrap();
                resolved.resolved_cell_deps.extend(
                    OutPointVec::from_slice(&data)
                        .unwrap()
                        .into_iter()
                        .map(|point| self.cell_meta(point)),
                );
                resolved.resolved_dep_groups.push(cell);
            } else {
                resolved.resolved_cell_deps.push(cell);
            }
        }
        let verifier = TransactionScriptsVerifier::new(
            Arc::new(resolved),
            self.ctx.clone(),
            self.consensus.clone(),
            self.env.clone(),
        );
        let mut groups = verifier.groups();
        let (_, group) = groups.next().expect("one lock group");
        assert!(groups.next().is_none(), "expected exactly one lock group");
        assert_eq!(
            verifier.select_version(&group.script).unwrap(),
            ScriptVersion::V2
        );
        drop(groups);
        verifier
    }

    fn verify_tx(&self, tx: &TransactionView) -> Result<u64, CkbError> {
        self.verifier(tx).verify(MAX_CYCLES)
    }

    fn lock(&mut self, args: &[u8]) -> Script {
        self.ctx
            .build_script_with_hash_type(&self.code, ScriptHashType::Type, args.to_vec().into())
            .unwrap()
    }

    fn build(&mut self, args: &[u8], index: usize, inputs: usize) -> TransactionView {
        let lock = self.lock(args);
        let recipient = self.lock(&[0x7c; 20]);
        let input_cell = capacity_cell(lock.clone(), 200);
        let tx = TransactionBuilder::default()
            .cell_deps(self.deps.clone())
            .output(capacity_cell(recipient, 100))
            .output(capacity_cell(lock, 99))
            .outputs_data([Bytes::new().pack(), Bytes::new().pack()]);
        (0..inputs)
            .fold(tx, |tx, n| {
                let point = out_point(0x22, index * 16 + n);
                self.ctx.create_cell_with_out_point(
                    point.clone(),
                    input_cell.clone(),
                    Bytes::new(),
                );
                tx.input(CellInput::new_builder().previous_output(point).build())
            })
            .build()
    }
}

fn sighash(
    tx: &TransactionView,
    zeroed: &WitnessArgs,
    group: &[usize],
    rest: &[Bytes],
) -> [u8; 32] {
    let mut hash = new_blake2b();
    hash.update(tx.hash().as_slice());
    let mut add = |w: &[u8]| {
        hash.update(&(w.len() as u64).to_le_bytes());
        hash.update(w);
    };
    add(zeroed.as_slice());
    for i in group {
        add(&rest[i - 1]);
    }
    for w in rest.iter().skip(tx.inputs().len() - 1) {
        add(w);
    }
    let mut digest = [0; 32];
    hash.finalize(&mut digest);
    digest
}

fn witness(lock: Vec<u8>) -> WitnessArgs {
    WitnessArgs::new_builder()
        .lock(Some(Bytes::from(lock)).pack())
        .build()
}

fn insert_witness(tx: &TransactionView, first: Bytes, rest: &[Bytes]) -> TransactionView {
    let witnesses = std::iter::once(first)
        .chain(rest.iter().cloned())
        .map(|w| w.pack());
    tx.as_advanced_builder()
        .set_witnesses(witnesses.collect())
        .build()
}

fn signed_witness(zeroed: &WitnessArgs, public: &[u8], sig: &[u8], legacy: bool) -> Bytes {
    let mut lock = Vec::new();
    if !legacy {
        lock.extend_from_slice(public);
    }
    lock.extend_from_slice(sig);
    zeroed
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(lock)).pack())
        .build()
        .as_bytes()
}

fn time(mut run: impl FnMut()) -> u128 {
    let start = Instant::now();
    for _ in 0..TIMING_REPEATS {
        run();
    }
    start.elapsed().as_nanos()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|v| format!("{v:02x}")).collect()
}

fn seed(tag: &[u8], index: usize) -> [u8; 32] {
    let mut state = new_blake2b();
    // Preserve the original fixture domain across project renames.
    state.update(b"StemSig Solo public fixture");
    state.update(&(index as u64).to_le_bytes());
    state.update(tag);
    let mut seed = [0; 32];
    state.finalize(&mut seed);
    seed
}

fn invalid(
    out: &mut impl Write,
    trial: &Trial,
    case: &str,
    deployment: &Deployment,
    tx: &TransactionView,
    expected_code: Option<i8>,
) {
    let err = deployment
        .verify_tx(tx)
        .expect_err("invalid transaction accepted")
        .to_string();
    assert!(err.contains("ValidationFailure"), "{case}: {err}");
    if let Some(code) = expected_code {
        assert!(
            err.contains(&format!("error code {code} ")),
            "{case}: {err}"
        );
    }
    writeln!(out, "{}\t{}\trejected\t{}", trial.name, case, err).unwrap();
}

fn validation(trial: &Trial, d: &mut Deployment, out: &mut impl Write) {
    let secp = Secp256k1::new();
    let key = Key::from_seed(trial.scheme, &seed(b"test", 1), &secp);
    let public = key.public_key(&secp);
    let legacy = trial.scheme == Scheme::Ckb;
    let unsigned = d.build(&key_hash(&public), 100, 1);
    let zero = witness(vec![0; trial.scheme.lock_bytes()]);
    let digest = sighash(&unsigned, &zero, &[], &[]);
    let signature = key.sign(&digest, &secp);
    let signed = signed_witness(&zero, &public, &signature, legacy);
    let mut bad_sig = signature.clone();
    bad_sig[0] ^= 1;
    let code = (!legacy).then_some(12);
    assert!(!crypto::verify(
        trial.scheme,
        &public,
        &bad_sig,
        &digest,
        &secp
    ));
    invalid(
        out,
        trial,
        "signature_bit_flip",
        &d,
        &insert_witness(
            &unsigned,
            signed_witness(&zero, &public, &bad_sig, legacy),
            &[],
        ),
        code,
    );

    let mut bad_scalar = signature.clone();
    let range = match trial.scheme {
        Scheme::Gls | Scheme::Jq => 16..48,
        Scheme::Ed | Scheme::Bip340 | Scheme::Ckb => 32..64,
    };
    bad_scalar[range].fill(0xff);
    assert!(!crypto::verify(
        trial.scheme,
        &public,
        &bad_scalar,
        &digest,
        &secp
    ));
    invalid(
        out,
        trial,
        "noncanonical_scalar",
        &d,
        &insert_witness(
            &unsigned,
            signed_witness(&zero, &public, &bad_scalar, legacy),
            &[],
        ),
        code,
    );

    let mut outputs: Vec<_> = unsigned.outputs().into_iter().collect();
    outputs[0] = outputs[0]
        .clone()
        .as_builder()
        .capacity(Capacity::bytes(99).unwrap())
        .build();
    let changed = unsigned.as_advanced_builder().set_outputs(outputs).build();
    invalid(
        out,
        trial,
        "transaction_changed",
        &d,
        &insert_witness(&changed, signed.clone(), &[]),
        code,
    );
    invalid(
        out,
        trial,
        "unsigned_extra_witness",
        &d,
        &insert_witness(&unsigned, signed.clone(), &[Bytes::from_static(b"extra")]),
        code,
    );
    invalid(out, trial, "missing_witness", &d, &unsigned, None);
    invalid(
        out,
        trial,
        "truncated_witness",
        &d,
        &insert_witness(&unsigned, signed.slice(..signed.len() - 1), &[]),
        (!legacy).then_some(10),
    );

    if legacy {
        let mut bad = signature;
        bad[64] = 4;
        invalid(
            out,
            trial,
            "invalid_recovery_id",
            &d,
            &insert_witness(&unsigned, signed_witness(&zero, &public, &bad, true), &[]),
            None,
        );
    } else {
        let wrong_key = Key::from_seed(trial.scheme, &seed(b"test", 2), &secp).public_key(&secp);
        invalid(
            out,
            trial,
            "wrong_public_key",
            &d,
            &insert_witness(
                &unsigned,
                signed_witness(&zero, &wrong_key, &signature, false),
                &[],
            ),
            Some(11),
        );

        // 0xff is invalid for GLS254/jq255e (reserved high bit) and BIP340 (x >= p).
        // The Ed25519 identity is a valid encoding that strict verification rejects.
        let mut bad_key = if trial.scheme == Scheme::Ed {
            [0; 32]
        } else {
            [0xff; 32]
        };
        if trial.scheme == Scheme::Ed {
            bad_key[0] = 1;
        }
        let bad_unsigned = d.build(&key_hash(&bad_key), 101, 1);
        let bad_digest = sighash(&bad_unsigned, &zero, &[], &[]);
        let bad_signature = key.sign(&bad_digest, &secp);
        assert!(!crypto::verify(
            trial.scheme,
            &bad_key,
            &bad_signature,
            &bad_digest,
            &secp
        ));
        invalid(
            out,
            trial,
            "invalid_or_low_order_key",
            &d,
            &insert_witness(
                &bad_unsigned,
                signed_witness(&zero, &bad_key, &bad_signature, false),
                &[],
            ),
            Some(12),
        );

        if trial.scheme == Scheme::Gls {
            // Check both sides of the scalar decoding boundary.
            let mut order = (-crrl::gls254::Scalar::ONE).encode();
            order[0] += 1;
            assert!(crrl::gls254::Scalar::decode(&order).is_none());
            for (case, encoded) in [
                ("scalar_zero", [0; 32]),
                ("scalar_group_order", order),
                (
                    "scalar_group_order_minus_one",
                    (-crrl::gls254::Scalar::ONE).encode(),
                ),
            ] {
                let mut sig = signature.clone();
                sig[16..48].copy_from_slice(&encoded);
                assert!(!crypto::verify(trial.scheme, &public, &sig, &digest, &secp));
                invalid(
                    out,
                    trial,
                    case,
                    d,
                    &insert_witness(&unsigned, signed_witness(&zero, &public, &sig, false), &[]),
                    Some(12),
                );
            }
            let neutral = [0; 32];
            let tx = d.build(&key_hash(&neutral), 103, 1);
            invalid(
                out,
                trial,
                "neutral_gls_key",
                &d,
                &insert_witness(&tx, signed_witness(&zero, &neutral, &signature, false), &[]),
                Some(12),
            );
        }
        let short_lock = witness(vec![0; trial.scheme.lock_bytes() - 1]);
        invalid(
            out,
            trial,
            "wrong_lock_length",
            d,
            &insert_witness(&unsigned, short_lock.as_bytes(), &[]),
            Some(10),
        );
        let mut wrong_offset = signed.to_vec();
        wrong_offset[8] ^= 1;
        invalid(
            out,
            trial,
            "bad_molecule_offset",
            &d,
            &insert_witness(&unsigned, wrong_offset.into(), &[]),
            Some(10),
        );
    }

    // Long first, group and extra witnesses cross the guest's streaming
    // boundaries. Include an empty extra witness and a present-empty field.
    let extended = d.build(&key_hash(&public), 102, 2);
    let first = zero
        .as_builder()
        .input_type(Some(Bytes::from(vec![0xa5; 4097])).pack())
        .output_type(Some(Bytes::new()).pack())
        .build();
    let rest = [
        Bytes::from(vec![0x42; 8193]),
        Bytes::new(),
        Bytes::from(vec![0x99; 4096]),
    ];
    let digest = sighash(&extended, &first, &[1], &rest);
    let signature = key.sign(&digest, &secp);
    let signed = signed_witness(&first, &public, &signature, legacy);
    let tx = insert_witness(&extended, signed.clone(), &rest);
    let cycles = d.verify_tx(&tx).expect("valid multi-witness fixture");
    writeln!(
        out,
        "{}\t{}\taccepted\t{}",
        trial.name, "streamed_witnesses", cycles
    )
    .unwrap();

    let mut changed = rest;
    changed[0] = Bytes::from_static(b"changed group witness");
    invalid(
        out,
        trial,
        "group_witness_changed",
        &d,
        &insert_witness(&extended, signed.clone(), &changed),
        code,
    );
    let mut malformed = signed.to_vec();
    let field_len_offset = 20 + trial.scheme.lock_bytes();
    malformed[field_len_offset] ^= 1;
    invalid(
        out,
        trial,
        "bad_optional_field_length",
        &d,
        &insert_witness(&extended, malformed.into(), &changed),
        (!legacy).then_some(10),
    );
}

fn main() {
    let mut args = env::args_os().skip(1);
    let elfs = args.next().expect("directory containing guest ELFs");
    let results = args.next().expect("output directory");
    assert!(args.next().is_none());
    let elfs = Path::new(&elfs);
    let results = Path::new(&results);
    fs::create_dir_all(results).unwrap();
    let writer = |name| BufWriter::new(fs::File::create(results.join(name)).unwrap());
    let mut samples = writer("samples.tsv");
    let mut validations = writer("validation.tsv");
    let mut deployments = writer("deployments.tsv");
    writeln!(samples, "trial\tsample\tdigest\tcycles\twitness_bytes\tlock_bytes\tsig_bytes\tinput_occupied_shannons\trecipient_occupied_shannons\tchange_occupied_shannons\ttx_bytes\tnative_repeats\tsign_total_ns\tnative_verify_total_ns\tvm_verify_ns").unwrap();
    writeln!(validations, "trial\tcase\tstatus\tdetail").unwrap();
    writeln!(
        deployments,
        "trial\trv64_elf_bytes\tcode_occupied_shannons\tdeps_occupied_shannons\tckb_data_hash"
    )
    .unwrap();
    let secp = Secp256k1::new();
    let mut gls_fixtures = Vec::new();

    for trial in TRIALS {
        eprintln!("running {}", trial.name);
        let legacy = trial.scheme == Scheme::Ckb;
        let elf: Bytes = if legacy {
            ckb_system_scripts::BUNDLED_CELL
                .get("specs/cells/secp256k1_blake160_sighash_all")
                .unwrap()
                .into_owned()
                .into()
        } else {
            fs::read(elfs.join(trial.name)).unwrap().into()
        };
        if legacy {
            fs::write(elfs.join(trial.name), &elf).unwrap();
        }
        let mut d = Deployment::new(elf, legacy);
        writeln!(
            deployments,
            "{}\t{}\t{}\t{}\t{}",
            trial.name,
            d.code_bytes,
            d.code_capacity,
            d.deps_capacity,
            hex(&d.code_data_hash)
        )
        .unwrap();

        for index in 0..SAMPLES {
            let key = Key::from_seed(trial.scheme, &seed(b"transfer", index), &secp);
            let public = key.public_key(&secp);
            let unsigned = d.build(&key_hash(&public), index, 1);
            let zero = witness(vec![0; trial.scheme.lock_bytes()]);
            let digest = sighash(&unsigned, &zero, &[], &[]);
            let sig = key.sign(&digest, &secp);
            assert!(crypto::verify(trial.scheme, &public, &sig, &digest, &secp));
            crypto::reference_check(trial.scheme, &public, &sig, &digest);
            if trial.name == "gls254-stock" {
                gls_fixtures.push((digest, sig.clone()));
            } else if trial.scheme == Scheme::Gls {
                assert_eq!(
                    gls_fixtures[index],
                    (digest, sig.clone()),
                    "GLS fixture changed"
                );
            }
            let sign = time(|| {
                black_box(key.sign(black_box(&digest), &secp));
            });
            let verify = time(|| {
                assert!(black_box(crypto::verify(
                    trial.scheme,
                    &public,
                    &sig,
                    &digest,
                    &secp
                )));
            });
            let first = signed_witness(&zero, &public, &sig, legacy);
            let tx = insert_witness(&unsigned, first.clone(), &[]);
            let verifier = d.verifier(&tx);
            let start = Instant::now();
            let cycles = verifier.verify(MAX_CYCLES).unwrap();
            let vm = start.elapsed().as_nanos();
            if index == 0 {
                assert_eq!(d.verify_tx(&tx).unwrap(), cycles);
            }
            let occupied = |cell: CellOutput| occupied(cell, &[]);
            let funding = d
                .ctx
                .get_cell(&tx.inputs().get(0).unwrap().previous_output())
                .unwrap()
                .0;
            writeln!(
                samples,
                "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
                trial.name,
                index,
                hex(&digest),
                cycles,
                first.len(),
                trial.scheme.lock_bytes(),
                trial.scheme.signature_bytes(),
                occupied(funding),
                occupied(tx.outputs().get(0).unwrap()),
                occupied(tx.outputs().get(1).unwrap()),
                tx.data().as_slice().len(),
                TIMING_REPEATS,
                sign,
                verify,
                vm
            )
            .unwrap();
        }
        validation(trial, &mut d, &mut validations);
        if trial.scheme == Scheme::Gls && trial.name != "gls254-stock" {
            let probe = fs::read(elfs.join(format!("{}-probe", trial.name))).unwrap();
            differential::check(trial.name, probe.into(), &mut validations);
        }
        samples.flush().unwrap();
        deployments.flush().unwrap();
        validations.flush().unwrap();
    }
}
