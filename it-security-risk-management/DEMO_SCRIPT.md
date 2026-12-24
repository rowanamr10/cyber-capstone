# Demo video (3-5 minutes) and oral questions

## Before recording

Start clean. The old data is moved, not deleted. In PowerShell, from `it-security-risk-management`:

```powershell
$old = "out\old-$(Get-Date -Format HHmmss)"
New-Item $old -ItemType Directory
foreach ($n in "governance", "uploads", "live.json", "reviews.json") { if (Test-Path "out\$n") { Move-Item "out\$n" $old } }
python decide.py setup u-ciso
python serve.py
```

- Choose a new passphrase for `setup`, and never say it or show it in the video.
- Open http://127.0.0.1:8000/ and a second PowerShell in the same folder. Make both fonts big.
- To record again, stop the server and repeat these commands.
- The files to send are in `data\samples`.

## Shot list

| Time | Show | Say (Egyptian Arabic) |
|---|---|---|
| 0:00-0:30 | The diagram in `README.md`. **Admin**: frameworks and assets. Open http://127.0.0.1:8000/api/v1/assets/profile | "دي منصة الـ GRC. فيها 7 قوانين ومعايير جاهزة، وبتقول للـ Red والـ Blue كل جهاز مهم قد إيه." |
| 0:30-1:20 | **Admin**, upload `nis2.pdf` with id `NIS2` (about 7 seconds). Second window: `python map.py --explain "NIS2:Art. 23(4)(a)" "GDPR:Art. 33(1)"`. **CISO**, Conflicts, Open the first one | "ده قانون عمره ما دخل النظام. طلع منه 322 requirement. وبيقارنه بالـ GDPR: الاتنين عايزين تبليغ، بس واحد خلال 24 ساعة والتاني 72، والسبب مكتوب من النص. ولو قانونين متعارضين بيعرض الاتنين على إنسان ومش بيختار." |
| 1:20-1:45 | Second window: `python risks.py --compare` | "نفس المخاطر بـ 6 طرق وبأوزان نختارها إحنا. الطرق بتختلف، عشان كده المحلل هو اللي بيختار." |
| 1:45-2:35 | **CISO**: R-01 is 48. **Red operator**: send `red_findings.json`. **CISO**: 61. **SOC analyst**: send `blue_incidents.json`. **CISO**: 54. Click R-01 for the evidence | "الـ Red أثبت ثغرة فالخطر طلع من 48 لـ 61. الـ Blue عمل virtual patch فنزل لـ 54. مش رجع 48 لأن فيه ثغرة لسه مفتوحة." |
| 2:35-3:00 | **CISO**: budget 200000 | "بـ 200 ألف جنيه بيختار 4 حلول بـ 195 ألف، ويقللوا الخسارة المتوقعة 545 ألف في السنة." |
| 3:00-3:25 | Second window: `python recovery.py` | "الـ RTO زائد الـ WRT لازم أقل من أو يساوي الـ MTD. والـ RPO شرط منفصل على البيانات. هنا الـ firewall وقته تمام، بس نسخ البيانات متأخر." |
| 3:25-4:00 | **CISO**: acting as Demo Head of E-commerce, ask to accept R-03 until 2027-06-30. Then Sign as `u-ciso` | "محدش يقدر يقبل خطر لوحده. الطلب بيفضل مستني لحد ما الـ CISO يوقع بالـ passphrase." |
| 4:00-4:40 | **SOC analyst**: Review of the first incident. Acting as Demo Compliance Officer, report a breach on AST-WEB-01 and open the draft notice. **Admin**: action log | "ده after-action review جاهز بالـ MTTD والـ MTTC والـ MTTR. ودي ساعة الـ 72 ساعة ومسودة التبليغ. وكل خطوة عملناها متسجلة." |

For the live presentation with the other two projects, use the commands under "Live risk from Red and Blue" in `README.md`.

## Oral questions

**ليه مش بتعتمدوا على الـ similarity في الـ mapping؟** جملتين ممكن يبقوا شبه بعض وواجباتهم مختلفة. بنقسم كل clause لواجبات ومواعيد واستثناءات ونقارنهم (`grc/mapping.py`). الـ similarity بتقترح بس فين نبص.

**فين الـ RAG؟** الـ retrieval هو البحث بالكلمات وبالمعنى (`grc/search.py`). الـ generation في الـ policies قوالب من بياناتنا، والـ LLM اختياري: رأي تاني على mapping أو مسودة procedure. لو نقل جملة مش موجودة في النص بنرفض رأيه.

**الـ AI بيقرر إيه؟** ولا حاجة. الأرقام والـ budget والـ recovery حسابات ثابتة، والموافقة لإنسان.

**لو قانونين متعارضين؟** مثال: GDPR بيقول امسح، وPCI بيقول احتفظ بالـ logs سنة. بنعرض النصين والسؤال والحلول الممكنة، وإنسان يقرر.

**إيه الفرق بين planned وinherent وresidual؟** Planned: الـ controls شغالة زي المكتوب. Inherent: بعد اللي الـ Red أثبته. Residual: بعد رد الـ Blue. وعمره ما ينزل عن الـ planned.

**ليه الـ threat مش بيبقى 5 بعد finding؟** لأن الـ Red فريقنا، مش مهاجم حقيقي. الـ finding بيثبت إن الـ weakness موجودة.

**الـ optimizer شغال إزاي؟** knapsack. بنجرب كل التركيبات (14 اختيار)، فالنتيجة هي الأفضل فعلا. الحلول اللي على نفس الخطر مفعولها بيتداخل، فمينفعش نجمعها.

**إيه الفرق بين RTO وWRT وMTD وRPO؟** RTO وقت رجوع الجهاز. WRT وقت رجوع الشغل. MTD أقصى توقف نستحمله. RPO أقصى بيانات نستحمل نخسرها، وبيتحسب لورا من لحظة العطل، فمش داخل في المعادلة.

**إزاي ضامنين إن الـ CISO هو اللي وافق؟** توقيع Ed25519، والمفتاح مقفول بـ passphrase. لو حد عدل القرار بعدها بيظهر `TAMPERED`. ومحدش بيوقع على طلبه.

**لو نفس الـ finding وصل مرتين، أو البيانات غلط؟** المكرر بيتعرف ومش بيرفع الخطر تاني. الغلط والـ unverified بيترفضوا بـ 422.

**الـ breach clock بيبدأ إمتى؟** لما إنسان يقول إن ده personal data breach. مواعيد الـ GDPR والـ PDPL جاية من الـ clauses نفسها.

**النتايج كويسة فعلا؟** على بياناتنا 60 من 61 ومفيش ربط غلط، بس القواعد اتكتبت وإحنا شايفينها. على قانونين جداد كانت 16 من 33. فالنظام بيساعد إنسان، مش بديل عنه.

**ليه مفيش PostgreSQL ولا pgvector زي الـ proposal؟** عندنا مئات الـ clauses مش ملايين. ملفات JSON وvectors في الذاكرة كفاية وأسهل في التشغيل.

**إيه اللي مش حقيقي؟** الشركة والأرقام والعقود. والنصوص تلخيص مننا مش النص الرسمي، ماعدا NIS2 الأصلي. ومفيش login.
