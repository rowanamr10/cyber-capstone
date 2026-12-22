# Demo video (3-5 minutes) and oral questions

## Before recording

```
cd fundamentals-of-cybersecurity
pip install -r requirements.txt
cd ../software-security && pip install -r requirements.txt && python run.py
cd ../fundamentals-of-cybersecurity
python evaluate.py
docker compose up -d --build target attacker
```
Open two terminals and make the font big.

## Shot list

| Time | Show | Say (Egyptian Arabic) |
|---|---|---|
| 0:00-0:30 | README architecture diagram and `shared/mock/assets.json` | "ده الـ Blue Team pipeline: بياخد logs من FortiGate وCisco وWindows وLinux، ويحولهم لشكل واحد. أهمية كل جهاز جاية من الـ GRC." |
| 0:30-1:30 | `python live.py --delay 0.02` | "دي 3 هجمات متعددة المراحل: network وWindows وLinux. كل alert بيطلع أثناء الهجوم، وتحته الـ SOAR بيقرر: يتنفذ لوحده ولا يستنى إنسان." |
| 1:30-2:30 | Terminal 1: `python live.py --follow out/lab --apply`. Terminal 2: `docker compose exec attacker bash /attack.sh` | "ده هجوم حقيقي في Docker: brute force وبعدين sudo وبعدين cron. الحساب بيتقفل والجهاز بيتعزل، وفي الآخر المهاجم مبيعرفش يدخل." |
| 2:30-3:20 | `python triage.py`, then `python respond.py`, then `--approve A4 --by rowan`, then `--request block_ip 10.10.0.5` | "كل incident معاه السبب والـ evidence. قفل حساب على الـ domain controller محتاج موافقة، وبلوك الـ DC مرفوض أصلاً." |
| 3:20-4:00 | `python export.py --resolve AST-DC-01 --by rowan` | "بنبعت MTTD وMTTC وMTTR للـ GRC، وبنعيد تجربة الـ PoCs بتاعة الـ Red Team على virtual patches." |
| 4:00-4:40 | `python dashboard.py` and open the page; scroll to the confusion matrix | "الـ hybrid جاب F1 حوالي 0.97 على أيام اختبار متشافتش. ولما غيرنا الهجوم، الـ high confidence recall نزل، يعني النظام بيسيب القرار للإنسان بدل ما يتصرف غلط." |

Run `docker compose down` at the end.

## Oral questions

**ليه rules وML مع بعض؟** الـ rules دقيقة ومفيهاش false alarms بس بتشوف اللي اتكتبلها بس (مفيش rule للـ DNS tunnelling). الـ ML بيمسك السلوك الغريب بس بيغلط أحياناً. مع بعض مسكوا 35 من 35 مرحلة.

**الفرق بين Random Forest وIsolation Forest؟** الأول supervised، اتعلم من أمثلة هجمات. التاني اتعلم الطبيعي بس، فيقدر يقول "ده غريب" على هجوم عمره ما شافه، وساعتها confidence قليلة ومفيش action.

**SHAP بيعمل إيه؟** بيقول كل feature زقت القرار ناحية "هجوم" قد إيه، فالمحلل يشوف السبب مش رقم بس.

**إزاي منعتوا الـ exercise_run_id يدخل الـ ML؟** `strip_for_ml` بتشيله، والـ features كلها أرقام سلوك (`pipeline/features.py`). والـ correlation بيحصل بعد الـ detection.

**لو واحد كتب تعليمات جوه log عشان يخدع الـ LLM؟** الـ LLM بيكتب كلام بس. الخطورة والـ action بيحددهم الكود، ولو الملخص ذكر event مش موجود بنرفضه.

**إزاي منعتوا الـ self-DoS؟** protected list، وموافقة بشرية للأجهزة المهمة، وrate cap، وTTL، وrollback.

**الـ injection في أوامر الـ SOAR؟** أسماء الحسابات والـ IPs جاية من logs المهاجم ممكن يكتب فيها، فبنتأكد من شكلها قبل أي أمر، وفي الـ lab بنشغل الأوامر من غير shell.

**إيه الـ blind spot؟** Kerberoasting البطيء (ticket كل 90 ثانية) من غير password spray قبله. شوفي `EVALUATION.md`.

**إيه اللي مش حقيقي؟** logs الشبكة والـ Windows محاكاة، والـ GRC والـ FortiGate والـ WAF mocks. الـ Linux بس live.
