# Software Security (CNC 418) — Demo video script

Target length: 4–6 minutes. Record the terminal + browser. The **offline** run is
the backbone (it always works); the **live** run proves it's real. Arabic talking
points are what to say while each shot plays.

---

## Shot 0 — Intro (20s)
Show the repo on GitHub.
> "ده الـ Red Team agent بتاعنا لمشروع الـ Software Security. فكرته: الـ AI بيخطّط،
> والكود بيثبت كل ثغرة determinstically — فمفيش نتايج متخيّلة."

## Shot 1 — Tests pass (20s)
```powershell
python -m pytest -q
```
> "71 اختبار كلهم ناجحين — كل طبقة في النظام متغطّية باختبارات."

## Shot 2 — The safety controls (30s)
Open `agent/execution.py`, point to `ALLOWED_NETWORKS`.
> "ده الـ allowlist — ثابت في الكود، مفيش حاجة وقت التشغيل تقدر توسّعه. الأداة
> بترفض أي هدف بره المعمل. فيه كمان rate limit و budget و audit log."

## Shot 3 — Offline end-to-end run (60s)  ← the core demo
```powershell
python run.py
```
Narrate the 4 stages as they print.
> "الخطوة الأولى بيرتّب الأهداف حسب خطورتها من فريق الـ GRC. بعدين بيهاجم ويثبت كل
> ثغرة — SQLi، IDOR، BOLA، prompt injection. بعدين بيربط خطوتين في attack chain.
> وآخره بيصدّر النتايج ويحسب الأرقام. لاحظوا: `false_positive_rate = 0.0`."

## Shot 4 — The artifacts (40s)
Open `out/findings.json` then `out/findings.sarif`.
> "ده الـ output بالشكل المتفق عليه مع فريق الـ GRC والـ Blue (API-03)، وكمان نسخة
> SARIF 2.1.0 — فورمات عالمي أي أداة تقراه."

## Shot 5 — Metrics (30s)
```powershell
python make_report.py
```
> "الأرقام جاهزة للتقرير: detection rate، precision 100%، false positives صفر —
> وده بالتصميم، مش صدفة، لأن مفيش finding بيخرج غير بعد ما الـ verifier يثبته."

## Shot 6 — Live proof on real Juice Shop (60s)
```powershell
cd lab ; docker compose up -d ; cd ..
python run.py --live
```
Show Juice Shop in the browser (http://127.0.0.1:3000), then the verified SQLi.
> "علشان نثبت إنه مش وهمي: ده Juice Shop حقيقي شغّال على Docker، والأداة أثبتت
> ثغرة الـ SQLi في تسجيل الدخول فعلاً — وفي نفس الوقت الـ allowlist حجب أي طلب
> بره المعمل."

## Shot 7 — Close (20s)
> "باختصار: AI بيخطّط، كود بيثبت، ضوابط أمان صارمة، ومخرجات متوافقة مع باقي
> الفريق. شكراً."

---

## Oral-exam quick answers (احفظيها)
- **"إزاي بتتجنبوا الـ false positives؟"** → كل finding لازم يعدّي على verifier
  deterministic (اختلاف boolean، فرق توقيت، قراءة بحسابين، canary، أو callback).
  اللي ما يتثبتش بيتشال. فالـ precision 100% بالتصميم.
- **"دور الـ LLM إيه بالظبط؟"** → بيخطّط بس — يرتّب الأهداف. مش بيقرّر وجود ثغرة،
  ومش بيشوف أي توكنز (بيشوف labels بس). والنظام بيشتغل من غير LLM أصلاً.
- **"إزاي ضامنين إنه مش هيخرج بره الـ scope؟"** → allowlist ثابت في الكود + رفض
  الـ hostnames + audit log لكل طلب.
- **"إيه الـ recall؟"** → مش بنّدّعيه، محتاج قايمة كاملة بكل ثغرات الهدف — شغل مستقبلي.
