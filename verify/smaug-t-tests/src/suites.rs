//! 시험 묶음: T2~T5의 (파일 이름, 함수, 사례) 목록. T1(KAT)은 [`crate::kat`], 누적 벡터는 [`accumulate`].

use crate::catalog::{FUNCS, find};
use crate::codec::W;
use crate::inputs::{Case, Gen};
use crate::rng::Rng;
use crate::target::{call_guarded, Target};
use crate::Mode;

pub struct Group {
    /// baseline 파일 이름 (확장자 없음)
    pub id: String,
    pub func: &'static str,
    pub cases: Vec<Case>,
}

pub const SUITES: [&str; 4] = ["T2", "T3", "T4", "T5"];

pub fn groups(suite: &str, mode: Mode, builder: &dyn Target) -> Vec<Group> {
    let g = Gen::new(mode, builder);
    match suite {
        "T2" => FUNCS
            .iter()
            .filter(|f| f.applies(mode))
            .map(|f| Group { id: f.name.into(), func: f.name, cases: g.t2(f) })
            .collect(),
        "T3" => FUNCS
            .iter()
            .filter(|f| f.applies(mode))
            .map(|f| Group { id: f.name.into(), func: f.name, cases: g.t3(f) })
            .collect(),
        "T4" => t4(&g),
        "T5" => t5(&g),
        _ => panic!("모르는 시험 {suite}"),
    }
}

fn grp(id: &str, func: &'static str, cases: Vec<Case>) -> Group {
    assert!(find(func).is_some(), "{func}");
    Group { id: id.into(), func, cases }
}

/// T4: malformed inputs (3-test-requirements.md section 6): the inputs the public API takes as bytes.
fn t4(g: &Gen) -> Vec<Group> {
    let p = g.p;
    let mut rng = Rng::from_label(&format!("T4/{}", g.mode.name()));
    let (pk, sk) = g.kem_keypair(&rng.bytes(32), &rng.bytes(32));
    let (ct, _) = g.kem_enc(&pk, &rng.bytes(p.msg_bytes));
    let (pk2, _) = g.kem_keypair(&rng.bytes(32), &rng.bytes(32));
    let s_len = p.pke_sk_bytes;

    // 확장 비밀키 변형 → kem_dec (C는 검사 없이 그대로 쓴다. 기대 결과 = C 출력, 거부 여부는 메인 창 결정)
    let mut sks: Vec<(String, Vec<u8>)> = Vec::new();
    let mut put = |name: &str, f: &dyn Fn(&mut Vec<u8>)| {
        let mut s = sk.clone();
        f(&mut s);
        sks.push((name.to_string(), s));
    };
    put("s-byte0=ff", &|s| s[0] = 0xff); // 계수 4개가 2비트 패턴 11 → 1-3 = -2
    put("s-last=ff", &|s| s[s_len - 1] = 0xff);
    put("s-all=ff", &|s| s[..s_len].fill(0xff));
    put("s-all=aa", &|s| s[..s_len].fill(0xaa)); // 패턴 10 → -1 (정상 범위)
    put("s-one11@mid", &|s| s[s_len / 2] = (s[s_len / 2] & 0xfc) | 0x03);
    put("pk-other", &|s| s[s_len + 32..].copy_from_slice(&pk2));
    put("pk-zero", &|s| s[s_len + 32..].fill(0));
    put("d-zero", &|s| s[s_len..s_len + 32].fill(0));
    put("all-zero", &|s| s.fill(0));
    put("all-ff", &|s| s.fill(0xff));
    for i in 0..8 {
        let mut s = sk.clone();
        rng.fill(&mut s[..s_len]);
        sks.push((format!("s-random{i}"), s));
    }
    let dec_sk = sks.iter().map(|(n, s)| (n.clone(), [s.clone(), ct.clone()].concat())).collect();

    // 암호문: 임의, 0, 0xFF
    let mut dec_ct = vec![
        ("ct-00".to_string(), [sk.clone(), vec![0; p.ct_bytes]].concat()),
        ("ct-ff".to_string(), [sk.clone(), vec![0xff; p.ct_bytes]].concat()),
    ];
    for i in 0..16 {
        dec_ct.push((format!("ct-random{i}"), [sk.clone(), rng.bytes(p.ct_bytes)].concat()));
    }

    // 공개키: 모든 비트 패턴이 유효한지 (q가 2의 거듭제곱 → 검사할 범위 없음). 임의·0·FF 공개키로 캡슐화
    let mut enc_pk = vec![
        ("pk-00".to_string(), [vec![0; p.pk_bytes], vec![7; p.msg_bytes]].concat()),
        ("pk-ff".to_string(), [vec![0xff; p.pk_bytes], vec![7; p.msg_bytes]].concat()),
    ];
    for i in 0..16 {
        enc_pk.push((format!("pk-random{i}"), [rng.bytes(p.pk_bytes), rng.bytes(p.msg_bytes)].concat()));
    }
    // 직렬화 왕복: 임의 바이트를 풀었다 다시 묶기 (같으면 모든 패턴이 유효)
    let mut unpack_pk = vec![("pk-ff".to_string(), vec![0xff; p.pk_bytes])];
    let mut unpack_ct = vec![("ct-ff".to_string(), vec![0xff; p.ct_bytes])];
    let mut unpack_sk = vec![("s-ff".to_string(), vec![0xff; p.pke_sk_bytes])];
    for i in 0..32 {
        unpack_pk.push((format!("random{i}"), rng.bytes(p.pk_bytes)));
        unpack_ct.push((format!("random{i}"), rng.bytes(p.ct_bytes)));
        unpack_sk.push((format!("random{i}"), rng.bytes(p.pke_sk_bytes)));
    }
    vec![
        grp("kem_dec-bad-sk", "kem_dec", dec_sk),
        grp("kem_dec-bad-ct", "kem_dec", dec_ct),
        grp("kem_enc_internal-bad-pk", "kem_enc_internal", enc_pk),
        grp("unpack_enck-any", "unpack_enck", unpack_pk),
        grp("unpack_ct-any", "unpack_ct", unpack_ct),
        grp("unpack_deck-any", "unpack_deck", unpack_sk),
    ]
}

/// T5: exception paths and ML-KEM-style tests (3-test-requirements.md section 8)
fn t5(g: &Gen) -> Vec<Group> {
    let p = g.p;
    let mode = g.mode;
    let mut rng = Rng::from_label(&format!("T5/{}", mode.name()));
    let mut out = Vec::new();

    // 암묵적 거부: 올바른 암호문의 모든 비트를 하나씩 뒤집기
    let (pk, sk) = g.kem_keypair(&rng.bytes(32), &rng.bytes(32));
    let (ct, _) = g.kem_enc(&pk, &rng.bytes(p.msg_bytes));
    let mut flips = Vec::new();
    for b in 0..p.ct_bytes * 8 {
        let mut c = ct.clone();
        c[b / 8] ^= 1 << (b % 8);
        flips.push((format!("bit{b}"), [sk.clone(), c].concat()));
    }
    out.push(grp("kem_dec-bitflip", "kem_dec", flips));

    // 재암호화 비교: 첫·마지막 바이트 전체, 한 비트, 그리고 원래 암호문
    let mut re = vec![("valid".to_string(), [sk.clone(), ct.clone()].concat())];
    for (nm, idx, x) in [("first^ff", 0, 0xffu8), ("last^ff", p.ct_bytes - 1, 0xff), ("first^01", 0, 1), ("last^80", p.ct_bytes - 1, 0x80)] {
        let mut c = ct.clone();
        c[idx] ^= x;
        re.push((nm.to_string(), [sk.clone(), c].concat()));
    }
    // c1 끝과 c2 시작의 경계
    let c2_start = p.k * p.ctpoly1_bytes;
    for (nm, idx) in [("c1-last", c2_start - 1), ("c2-first", c2_start)] {
        let mut c = ct.clone();
        c[idx] ^= 1;
        re.push((nm.to_string(), [sk.clone(), c].concat()));
    }
    out.push(grp("kem_dec-reenc", "kem_dec", re));

    // HWT 난수 소진(-1) 경로: SHAKE 출력 주입
    let mut hs = Vec::new();
    let real = |rng: &mut Rng| rng.bytes(680);
    hs.push(("zeros".to_string(), vec![0u8; 680]));
    hs.push(("ff".to_string(), vec![0xffu8; 680]));
    for i in 0..8 {
        hs.push((format!("random{i}"), real(&mut rng)));
    }
    // 앞 256 단어를 0으로 (t>0인 자리마다 거부) → 남은 52 단어로 버티다 소진
    for i in 0..8 {
        let mut s = real(&mut rng);
        s[..512].fill(0);
        hs.push((format!("head0-{i}"), s));
    }
    // 거부를 정확히 r번 일으키기: s=255 (i=1) 자리부터 r개를 0으로 (t=1 > 0 이면 0은 거부)
    for r in [1usize, 26, 51, 52, 53] {
        let mut s = vec![0xffu8; 680];
        let mut idx = 0;
        let mut count = 0;
        for i in 0..256usize {
            let sv = (256 - i) as u32;
            if 65536 % sv > 0 && count < r {
                s[2 * i] = 0;
                s[2 * i + 1] = 0;
                count += 1;
            }
            idx = i;
        }
        let _ = idx;
        hs.push((format!("reject{r}"), s));
    }
    out.push(grp("hwt_stream-exhaust", "hwt_stream", hs.clone()));
    // 같은 난수열을 rej_sample_mod에 직접 (앞 616 B = 308 단어)
    let rej = hs.iter().map(|(n, s)| (n.clone(), s[..616].to_vec())).collect();
    out.push(grp("rej_sample_mod-exhaust", "rej_sample_mod", rej));

    // expand_s 재시도: 다항식별 실패 횟수
    let mut es = Vec::new();
    for i in 0..p.k {
        let mut f = vec![0u8; p.k];
        f[i] = 1;
        es.push((format!("fail1@{i}"), [rng.bytes(32), f].concat()));
    }
    for f in [0u8, 2, 17, 255] {
        es.push((format!("all{f}"), [rng.bytes(32), vec![f; p.k]].concat()));
    }
    out.push(grp("expand_s_forced-retry", "expand_s_forced", es));

    // RNG 실패: 키 생성은 randombytes를 2번(d, seed), 캡슐화는 1번(mu) 부른다
    let mut kp = Vec::new();
    for fc in [-1i8, 0, 1] {
        kp.push((format!("fail{fc}"), W::new().i8(fc).bytes(&rng.bytes(64)).done()));
    }
    out.push(grp("kem_keypair_rng-fail", "kem_keypair_rng", kp));
    let mut ke = Vec::new();
    for fc in [-1i8, 0] {
        ke.push((format!("fail{fc}"), W::new().bytes(&pk).i8(fc).bytes(&rng.bytes(p.msg_bytes)).done()));
    }
    out.push(grp("kem_enc_rng-fail", "kem_enc_rng", ke));
    out
}

/// 거부 값 확인 (명세 Figure 8): ss = G(d, H(c'))의 뒤 32바이트. 같은 구현의 해시로 계산한다.
/// 반환: (거부 값과 같은 사례 수, 전체)
pub fn check_rejection(t: &dyn Target, mode: Mode, cases: &[Case], outputs: &[Vec<u8>]) -> (usize, usize) {
    let p = mode.params();
    let mut same = 0;
    for ((_, input), ss) in cases.iter().zip(outputs) {
        let (sk, ct) = input.split_at(p.kem_sk_bytes);
        let d = &sk[p.pke_sk_bytes..p.pke_sk_bytes + 32];
        let h = call_guarded(t, Mode::Mode1, "sha3_256", &W::new().u16(ct.len() as u16).bytes(ct).done());
        let Ok(h) = h else { return (0, 0) };
        let gin = W::new().u16(64).u16(32).bytes(d).u16(32).bytes(&h).done();
        let Ok(gout) = call_guarded(t, mode, "hash_g", &gin) else { return (0, 0) };
        if gout[32..] == ss[..] {
            same += 1;
        }
    }
    (same, cases.len())
}

/// 누적 벡터 (ML-KEM accumulated 방식). 결정적 입력으로 키 생성·캡슐화·디캡슐화를 반복하고
/// 출력 pk ‖ sk ‖ ct ‖ ss ‖ ss(임의 암호문)을 SHA-256에 차례로 흡수한다.
/// 반환: 각 체크포인트(반복 수)에서의 SHA-256 값.
pub fn accumulate(t: &dyn Target, mode: Mode, checkpoints: &[usize]) -> Result<Vec<(usize, [u8; 32])>, String> {
    use sha2::Digest;
    let p = mode.params();
    let mut rng = Rng::from_label(&format!("ACC/{}", mode.name()));
    let mut h = sha2::Sha256::new();
    let mut res = Vec::new();
    let max = *checkpoints.iter().max().unwrap_or(&0);
    let call = |f: &str, i: &[u8]| call_guarded(t, mode, f, i).map_err(|e| format!("{f}: {e:?}"));
    for it in 1..=max {
        let kp = call("kem_keypair_internal", &rng.bytes(64))?;
        let (pk, sk) = kp.split_at(p.pk_bytes);
        let enc = call("kem_enc_internal", &[pk, &rng.bytes(p.msg_bytes)].concat())?;
        let (ct, ss) = enc.split_at(p.ct_bytes);
        let ss2 = call("kem_dec", &[sk, ct].concat())?;
        if ss2 != ss {
            return Err(format!("반복 {it}: 복호화 공유키가 다름"));
        }
        let ss3 = call("kem_dec", &[sk, &rng.bytes(p.ct_bytes)].concat())?;
        h.update(&kp);
        h.update(&enc);
        h.update(&ss3);
        if checkpoints.contains(&it) {
            res.push((it, h.clone().finalize().into()));
        }
    }
    Ok(res)
}

pub const ACC_CHECKPOINTS: [usize; 3] = [100, 1000, 30000];
