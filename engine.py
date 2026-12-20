"""ConsentLens analysis engine: rule-based, local, explainable. No network or paid APIs."""
import re

DIMS = [("purpose", "Purpose clarity", 15), ("minimization", "Data minimization", 15),
        ("collection", "Collection transparency", 15), ("sharing", "Third-party sharing transparency", 15),
        ("retention", "Retention transparency", 10), ("withdrawal", "Withdrawal accessibility", 10),
        ("granularity", "Consent granularity", 10), ("pressure", "User choice and pressure", 10)]
DATA = {
    "Name": r"\b(full |first |last )?names?\b", "Email": r"e-?mail", "Phone number": r"phone|mobile number|telephone",
    "Address": r"\b(home |postal |street |mailing )?address(es)?\b", "Location": r"location|gps|geolocation",
    "Contacts": r"contact list|contacts\b|address book", "Financial information": r"\bbank|credit card|debit card|payment|financial|\bupi\b|net ?banking",
    "Identification information": r"aadhaar|passport|government[- ]issued|\bid (card|number|proof)|driving licen[cs]e|\bssn\b|\bpan card",
    "Biometric information": r"biometric|fingerprint|face (scan|id|recognition)|facial", "Device information": r"device (id|information|data)|ip address|browser|cookies",
    "Device permissions": r"camera|microphone|\bsms\b|text messages|call logs?"}
SENSITIVE = {"Financial information", "Identification information", "Biometric information", "Contacts", "Device permissions"}
NEG = re.compile(r"\b(do not|does not|don't|doesn't|never|will not|won't|cannot|can't|not)\b", re.I)
SEV = ["None", "Low", "Moderate", "High", "Severe"]
ALLOW = [(r"rating|review|survey|feedback|task|job|hotel", {"Name", "Email", "Phone number"}),
         (r"deliver|shipping|order", {"Name", "Email", "Phone number", "Address", "Location"}),
         (r"payment|purchase|checkout|subscription", {"Name", "Email", "Phone number", "Address", "Financial information"}),
         (r"kyc|verif|bank|loan|identity", {"Name", "Email", "Phone number", "Address", "Identification information", "Financial information", "Biometric information"}),
         (r"messag|chat|social|friend", {"Name", "Email", "Phone number", "Contacts", "Device permissions"}),
         (r"map|navigat|ride|taxi|nearby", {"Name", "Location", "Phone number"})]
DEFAULT_ALLOW = {"Name", "Email", "Phone number", "Device information"}


def split(text):
    t = re.sub(r"[ \t]+", " ", text.strip())
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+|\n+", t) if len(s.strip()) > 3]


def find(sents, pat):
    r = re.compile(pat, re.I)
    return [s for s in sents if r.search(s)]


def classify_sharing(sents):
    out = {"prohibited": [], "conditional": [], "permitted": [], "sold": []}
    kw = r"\b(share|sell|sold|disclose|third[- ]part\w*|partners?|affiliates?|advertisers?)\b"
    for s in sents:
        for cl in re.split(r";|,? but |,? however,? ", s):
            if not re.search(kw, cl, re.I):
                continue
            neg = NEG.search(cl)
            if re.search(r"\b(sell|sold)\b", cl, re.I) and not neg: k = "sold"
            elif neg: k = "prohibited"
            elif re.search(r"only if|unless|with your (consent|permission)|if you (agree|consent)|opt[- ]in|your consent", cl, re.I): k = "conditional"
            else: k = "permitted"
            if s not in out[k]: out[k].append(s)
    return out


def detect_gaps(sents, cats, purpose):
    allowed, matched = set(), False
    for pat, s in ALLOW:
        if re.search(pat, purpose, re.I): allowed |= s; matched = True
    if not matched: allowed = set(DEFAULT_ALLOW)
    gaps = []
    for c, ev in cats.items():
        if c in allowed:
            gaps.append(dict(data=c, verdict="relevant", evidence=ev[0], explanation=f"{c} is plausibly needed for the stated purpose."))
        else:
            sev = c in SENSITIVE
            gaps.append(dict(data=c, verdict="excessive", evidence=ev[0], explanation=
                f"{c} is not normally needed for \"{purpose[:80] or 'the purpose described'}\"." + (" It is sensitive, so the organization should justify it." if sev else " It may still be justified; ask why it is needed.")))
    req = r"\b(ask|require|need|provide|share|submit|send|collect|enter|give)\w*\b"
    for s in find(sents, r"net ?banking|bank(ing)? password|\botp\b|one[- ]time (password|code)|\bcvv\b|\bpin\b|card number"):
        if re.search(req, s, re.I) and not NEG.search(s):
            gaps.insert(0, dict(data="Credentials or payment secrets", verdict="critical", evidence=s,
                explanation="Banking passwords, OTPs, PINs and CVVs are never needed to run a service or task. Do not provide them."))
    return gaps, matched


def analyze(text, purpose=""):
    sents = split(text)
    cats = {c: find(sents, p)[:2] for c, p in DATA.items() if find(sents, p)}
    gaps, _ = detect_gaps(sents, cats, purpose or text)
    dims, states = [], {}

    def add(k, sev, ev, why, rec, state):
        d = next(x for x in DIMS if x[0] == k)
        states[k] = state
        dims.append(dict(key=k, label=d[1], weight=d[2], severity=sev, status="UNKNOWN" if sev is None else "ASSESSED", evidence=ev[:3], why=why, recommendation=rec))

    # purpose
    pur = find(sents, r"\b(in order to|to provide|to improve|to process|to verify|to personali[sz]e|to send|to complete|for the purpose|used to|so that|purposes?)\b")
    vague = find(sents, r"business purposes|other purposes|any purpose|including but not limited|as we see fit|related purposes")
    if vague and pur: add("purpose", 2, vague, "Some purposes are specific but others are left broad.", "Ask which exact purposes apply.", "mixed")
    elif vague: add("purpose", 3, vague, "Purposes are described too broadly to know what you are agreeing to.", "Ask for specific purposes.", "vague")
    elif pur: add("purpose", 0, pur, "Purposes are stated.", "No action needed.", "clear")
    else: add("purpose", None, [], "No purpose of collection is mentioned.", "Ask why each item is collected.", "unknown")
    # minimization
    sens = [c for c in cats if c in SENSITIVE]
    crit = any(g["verdict"] == "critical" for g in gaps)
    exc = [g for g in gaps if g["verdict"] in ("excessive", "critical")]
    if not cats: add("minimization", None, [], "No data categories were identified.", "Ask what data is collected.", "unknown")
    else:
        sev = 4 if crit else {0: 0}.get(len(sens), 2 if len(sens) == 1 else 3)
        if not crit and not exc: sev = min(sev, 1)
        add("minimization", sev, [g["evidence"] for g in exc] or [e[0] for e in cats.values()], 
            "Requested data looks proportionate to the purpose." if sev <= 1 else "Some requested data goes beyond what the purpose seems to need.", "Provide only what is necessary; decline the rest.", "ok" if sev <= 1 else "excessive")
    # collection
    col = find(sents, r"\b(collect|gather|obtain|request|require|access to|ask for|need)\w*\b")
    broad = find(sents, r"any (and all )?(information|data)|all (information|data) (about|available)")
    if broad: add("collection", 3, broad, "Collection is described as open-ended.", "Ask for a list of what is collected.", "broad")
    elif col and cats: add("collection", 0, col, "The policy says what is collected.", "No action needed.", "clear")
    elif col: add("collection", 2, col, "Collection is mentioned but the data is not named.", "Ask what exactly is collected.", "partial")
    else: add("collection", None, [], "No statement about collection.", "Ask what is collected.", "unknown")
    # sharing
    sh = classify_sharing(sents)
    if sh["prohibited"] and (sh["permitted"] or sh["sold"]):
        st, sev, ev = "contradictory", 3, sh["prohibited"] + sh["permitted"] + sh["sold"]
        why = "The text both denies and allows sharing. This is a contradiction."
    elif sh["sold"]: st, sev, ev, why = "sold", 4, sh["sold"], "Data may be sold."
    elif sh["permitted"]: st, sev, ev, why = "permitted", 3, sh["permitted"], "Data may be shared with third parties without conditions."
    elif sh["conditional"]: st, sev, ev, why = "conditional", 1, sh["conditional"], "Sharing happens only under stated conditions."
    elif sh["prohibited"]: st, sev, ev, why = "prohibited", 0, sh["prohibited"], "The policy states that data is not shared or sold."
    else: st, sev, ev, why = "unknown", None, [], "Sharing is not mentioned."
    add("sharing", sev, ev, why, "Ask who receives your data and why." if sev != 0 else "No action needed.", st)
    # retention
    per = [s for s in find(sents, r"\b\d+\s*(day|week|month|year)s?\b") if re.search(r"retain|keep|store|delet|retention|erase|remove", s, re.I)]
    ind = find(sents, r"indefinite|as long as (necessary|needed)|permanently|forever")
    men = find(sents, r"\b(retain|retention|store|keep|delete|erase)\w*\b")
    if per: add("retention", 0, per, "A retention period is stated.", "No action needed.", "clear")
    elif ind: add("retention", 4 if re.search(r"indefinite|forever", ind[0], re.I) else 3, ind, "Data may be kept without a fixed end date.", "Ask for a retention period.", "indefinite")
    elif men: add("retention", 2, men, "Storage is mentioned but no time period is given.", "Ask how long data is kept.", "unclear")
    else: add("retention", None, [], "Retention is not mentioned.", "Ask how long data is kept.", "unknown")
    # withdrawal
    blk = find(sents, r"(cannot|can't|may not|no right to) (be )?(withdraw|revoke|opt[- ]out)\w*|non-?revocable|irrevocabl")
    wd = [s for s in find(sents, r"\b(withdraw|revoke|opt[- ]out|unsubscribe|delete (your|my) (account|data))\b") if s not in blk and not NEG.search(s)]
    if blk: add("withdrawal", 4, blk, "The text says consent cannot be withdrawn.", "Do not agree unless withdrawal is possible.", "blocked")
    elif wd:
        has = find(wd, r"@|settings|contact us|email us|support|portal")
        add("withdrawal", 0 if has else 1, wd, "You can withdraw consent." + ("" if has else " No contact method is given."), "Keep the withdrawal route handy.", "available")
    else: add("withdrawal", None, [], "Withdrawal is not mentioned.", "Ask how to withdraw consent.", "unknown")
    # granularity
    bun = find(sents, r"by (using|continuing|signing|registering)|all of the (above|following) purposes|agree to all|bundled|as a condition of")
    sep = find(sents, r"\b(optional|separately|opt[- ]in|choose which|individual(ly)? consent)\b")
    if bun and sep: add("granularity", 2, bun + sep, "Some choices are separate but others are bundled.", "Decline optional items individually.", "mixed")
    elif bun: add("granularity", 3, bun, "Consent is bundled into one agreement.", "Ask to consent per purpose.", "bundled")
    elif sep: add("granularity", 0, sep, "Optional uses can be accepted separately.", "No action needed.", "separate")
    else: add("granularity", None, [], "Nothing is said about separate choices.", "Ask for per-purpose choices.", "unknown")
    # pressure
    fee = find(sents, r"registration fee|deposit|processing fee|advance payment|pay (a|an) .*fee")
    coe = find(sents, r"\b(must (accept|agree|provide)|mandatory|no access unless|otherwise,? you (cannot|will not)|required to (accept|agree)|urgent|act now|immediately|limited time)\b")
    vol = find(sents, r"\b(optional|voluntary|you may decline|without affecting)\b")
    if fee: add("pressure", 4, fee + coe, "Upfront payment is requested, which is a common scam signal.", "Do not pay to get a job or service.", "pressure")
    elif coe and not vol: add("pressure", 3, coe, "Agreement is pushed as mandatory or urgent.", "Take time before agreeing.", "pressure")
    elif coe: add("pressure", 2, coe + vol, "Some items are mandatory, others optional.", "Accept only the mandatory ones.", "mixed")
    elif vol: add("pressure", 0, vol, "Optional choices are offered.", "No action needed.", "free")
    else: add("pressure", None, [], "Nothing indicates pressure or choice.", "Check whether you can say no.", "unknown")

    known = [d for d in dims if d["severity"] is not None]
    kw = sum(d["weight"] for d in known)
    score = round(sum(d["severity"] / 4 * d["weight"] for d in known) / kw * 100) if kw else 0
    level = "Low" if score < 25 else "Moderate" if score < 50 else "High" if score < 75 else "Very High"
    return dict(
        score=score, level=level, coverage=kw, dims=dims, states=states, categories=cats,
        purposes=pur[:5], missing=[d["label"] for d in dims if d["severity"] is None],
        gaps=gaps, emails=sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text)))[:3], sentences=len(sents),
        recommendations=sorted({d["recommendation"] for d in dims if d["severity"] != 0 and d["recommendation"] != "No action needed."}),
        note="Unknown items are left out of the score and shown as missing information. This is an assessment of the text, not a judgement of the company.")
