//! The `kpqc-calc sig` commands as a user runs them: files, options and exit codes.

use calc_core::codec::decode_file;
use calc_core::sig_by_name;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn kpqc(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kpqc-calc"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

/// Runs and checks the exit code; returns stdout.
fn run(dir: &Path, code: i32, args: &[&str]) -> String {
    let o = kpqc(dir, args);
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(code), "{args:?}: {err}");
    String::from_utf8(o.stdout).unwrap()
}

/// An empty folder, removed on drop.
struct Temp(PathBuf);

impl Temp {
    fn new(name: &str) -> Self {
        let p = std::env::temp_dir().join(format!("kpqc-cli-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const SEED: &str = "061550234d158c5ec95595fe04ef7a25767f2e24cc2bc479d09d86dc9abcfde7056a8c266f9ef97ed08541dbd2e1ffa1";

#[test]
fn sign_and_verify_with_files() {
    let t = Temp::new("files");
    let d = &t.0;
    for alg in calc_core::SIGNATURES {
        let a = ["--alg", alg];
        let cmd = |op: &'static str, rest: &[&'static str]| [&["sig", op], &a[..], rest].concat();
        run(
            d,
            0,
            &cmd("keygen", &["--sk-out", "key.bin", "--pk-out", "key.pub"]),
        );
        // A message that looks like PEM or starts with "@" in a file is taken as it is.
        std::fs::write(
            d.join("m.txt"),
            "-----BEGIN X-----\nAA==\n-----END X-----\n",
        )
        .unwrap();
        run(
            d,
            0,
            &cmd(
                "sign",
                &[
                    "--sk",
                    "@key.bin",
                    "--msg",
                    "@m.txt",
                    "--ctx",
                    "c",
                    "--sig-out",
                    "sig.bin",
                ],
            ),
        );

        let out = run(
            d,
            0,
            &cmd(
                "verify",
                &[
                    "--pk", "@key.pub", "--msg", "@m.txt", "--ctx", "c", "--sig", "@sig.bin",
                ],
            ),
        );
        assert_eq!(
            out.replace('\r', ""),
            format!("alg = {alg}\nresult = valid\n")
        );
        let ctx_hex = cmd(
            "verify",
            &[
                "--pk",
                "@key.pub",
                "--msg",
                "@m.txt",
                "--ctx-hex",
                "63",
                "--sig",
                "@sig.bin",
            ],
        );
        run(d, 0, &ctx_hex);
        for wrong in [
            &["--msg", "@m.txt"][..],
            &["--msg", "@m.txt", "--ctx", "d"],
            &["--msg", "other", "--ctx", "c"],
        ] {
            let args = [
                &cmd("verify", &["--pk", "@key.pub", "--sig", "@sig.bin"]),
                wrong,
            ]
            .concat();
            assert!(run(d, 1, &args).contains("result = not valid"));
        }

        // The files are what the library and the GUI read.
        let read = |n: &str| decode_file(&std::fs::read(d.join(n)).unwrap()).unwrap();
        let lib = sig_by_name(alg).unwrap();
        let msg = std::fs::read(d.join("m.txt")).unwrap();
        calc_core::sig::with_large_stack(|| {
            lib.verify(&read("key.pub"), b"c", &msg, &read("sig.bin"))
        })
        .unwrap();
        assert_eq!(read("sig.bin").len(), lib.sizes().signature);
    }
}

#[test]
fn malformed_input_is_exit_code_2() {
    let t = Temp::new("bad");
    let d = &t.0;
    run(
        d,
        0,
        &[
            "sig", "keygen", "--alg", "haetae-2", "--sk-out", "sk", "--pk-out", "pk",
        ],
    );
    run(
        d,
        0,
        &[
            "sig",
            "sign",
            "--alg",
            "haetae-2",
            "--sk",
            "@sk",
            "--msg",
            "-m",
            "--sig-out",
            "sig",
        ],
    );
    let sig = std::fs::read(d.join("sig")).unwrap();
    std::fs::write(d.join("short"), &sig[1..]).unwrap();
    let verify = |rest: &[&str], code| {
        run(
            d,
            code,
            &[&["sig", "verify", "--alg", "haetae-2", "--pk", "@pk"], rest].concat(),
        );
    };
    verify(&["--msg", "-m", "--sig", "@sig"], 0);
    verify(&["--msg", "-m", "--sig", "@short"], 2);
    verify(&["--msg", "-m", "--sig", "zz"], 2);
    verify(&["--msg", "-m", "--sig", "@none"], 2);
    verify(&["--msg", "@none", "--sig", "@sig"], 2);
    verify(&["--msg-hex", "2d6", "--sig", "@sig"], 2);
    verify(&["--msg-hex", "2d6d", "--sig", "@sig"], 0);
    verify(&["--sig", "@sig"], 2);
    verify(&["--msg", "-m", "--msg-hex", "00", "--sig", "@sig"], 2);
    let long = "00".repeat(256);
    verify(&["--msg", "-m", "--ctx-hex", &long, "--sig", "@sig"], 2);
    run(d, 2, &["sig", "keygen", "--alg", "smaug-t-3"]);
    run(
        d,
        2,
        &[
            "sig",
            "sign",
            "--alg",
            "haetae-2",
            "--sk",
            "@sk",
            "--msg",
            "m",
            "--deterministic",
            "--seed",
            SEED,
        ],
    );
}

#[test]
fn seeded_and_deterministic_runs_repeat() {
    let t = Temp::new("seed");
    let d = &t.0;
    let keygen = [
        "--json",
        "sig",
        "keygen",
        "--alg",
        "haetae-2",
        "--seed",
        SEED,
        "--expanded",
    ];
    let k = run(d, 0, &keygen);
    assert_eq!(k, run(d, 0, &keygen));
    let k: serde_json::Value = serde_json::from_str(&k).unwrap();
    let (sk, esk) = (
        k["sk"].as_str().unwrap(),
        k["sk_expanded"].as_str().unwrap(),
    );
    assert_eq!((sk.len(), esk.len()), (64, 2816));
    let sign = |sk: &str, extra: &[&str]| {
        run(
            d,
            0,
            &[
                &["sig", "sign", "--alg", "haetae-2", "--msg", "m", "--sk", sk],
                extra,
            ]
            .concat(),
        )
    };
    let det = sign(sk, &["--deterministic"]);
    assert_eq!(det, sign(esk, &["--deterministic"]), "both key forms");
    assert_eq!(sign(sk, &["--seed", SEED]), sign(sk, &["--seed", SEED]));
    assert_ne!(sign(sk, &[]), sign(sk, &[]), "random by default");
}

#[test]
fn list_and_kat() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let v: serde_json::Value = serde_json::from_str(&run(&root, 0, &["--json", "list"])).unwrap();
    let sigs: Vec<_> = v
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["kind"] == "signature")
        .collect();
    assert_eq!(sigs.len(), 9);
    assert_eq!(sigs[1]["sig"], 2349);
    assert_eq!(
        (&sigs[7]["name"], &sigs[7]["sig"], &sigs[7]["sk_expanded"]),
        (&"aimer-256f".into(), &31_360.into(), &().into())
    );
    assert!(run(&root, 0, &["list"]).contains("haetae-5"));

    let rsp = "baseline/haetae/kat/PQCsignKAT_haetae_mode2.rsp";
    if !root.join(rsp).is_file() {
        eprintln!("SKIP: {rsp} not found");
        return;
    }
    let out = run(
        &root,
        0,
        &["kat", "--alg", "haetae-2", "--rsp", rsp, "--count", "2"],
    );
    assert!(out.contains("2/2 records passed"));
    assert!(
        run(
            &root,
            1,
            &["kat", "--alg", "haetae-3", "--rsp", rsp, "--count", "1"]
        )
        .contains("0/1")
    );
    run(
        &root,
        2,
        &[
            "kat",
            "--alg",
            "haetae-2",
            "--rsp",
            "baseline/smaug-t/kat/PQCkemKAT_smaugt_mode1.rsp",
        ],
    );
    // The short AIMer form, with the request file next to it.
    let aimer = |code, alg, file: &str| {
        run(
            &root,
            code,
            &["kat", "--alg", alg, "--rsp", file, "--count", "2"],
        )
    };
    assert!(
        aimer(0, "aimer-128f", "baseline/aimer/kat/aimer-128f.txt").contains("2/2 records passed")
    );
    assert!(
        aimer(1, "aimer-128s", "baseline/aimer/kat/aimer-128f.txt").contains("0/2 records passed")
    );
    let t = Temp::new("kat");
    let alone = t.0.join("aimer-128f.txt");
    std::fs::copy(root.join("baseline/aimer/kat/aimer-128f.txt"), &alone).unwrap();
    aimer(2, "aimer-128f", alone.to_str().unwrap());
}

/// AIMer: one key format, rejected when its parts do not belong together, and no file is
/// written when a form is asked for that does not exist.
#[test]
fn aimer_keys() {
    let t = Temp::new("aimer");
    let d = &t.0;
    let keygen = |rest: &[&str], code| {
        run(
            d,
            code,
            &[&["sig", "keygen", "--alg", "aimer-128f"], rest].concat(),
        )
    };
    keygen(&["--sk-out", "sk", "--pk-out", "pk", "--expanded"], 2);
    assert!(!d.join("sk").exists() && !d.join("pk").exists());
    keygen(&["--sk-out", "sk", "--pk-out", "pk", "--seed", SEED], 0);
    let mut sk = std::fs::read(d.join("sk")).unwrap();
    assert_eq!(
        (sk.len(), &sk[16..]),
        (48, std::fs::read(d.join("pk")).unwrap().as_slice()),
        "pt, then the public key"
    );
    sk[0] ^= 1;
    std::fs::write(d.join("bad"), &sk).unwrap();
    let o = kpqc(
        d,
        &[
            "sig",
            "sign",
            "--alg",
            "aimer-128f",
            "--sk",
            "@bad",
            "--msg",
            "m",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("secret key rejected"));
}
