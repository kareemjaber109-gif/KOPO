# دليل تشغيل مشروع KOPO (Setup Guide)

هذا الدليل يوضح جميع المكتبات والخطوات اللازمة لتشغيل المشروع (الباك إند والفرونت إند) على أي جهاز جديد.

---

## 1. المتطلبات الأساسية (Prerequisites)
- **Python:** إصدار 3.10 أو 3.11 أو 3.12
- **Node.js:** إصدار 18 أو 20 أو أحدث (مع npm)
- **Git**

---

## 2. تثبيت مكتبات الباك إند والذكاء الاصطناعي (Python Backend)

افتح التيرمينال في المجلد الرئيسي للمشروع ونفذ:

```bash
# إنشاء بيئة افتراضية (اختياري ومفضل)
python -m venv .venv

# تفعيل البيئة:
# على Windows:
.venv\Scripts\activate
# على Linux / Mac:
source .venv/bin/activate

# تثبيت جميع المكتبات بضغطة واحدة:
pip install -r requirements.txt
```

### قائمة مكتبات البايثون في `requirements.txt`:
* **الموديلات والذكاء الاصطناعي:** `torch` (LSTM & Autoencoder), `xgboost`, `scikit-learn` (Random Forest & Isolation Forest), `numpy`, `pandas`, `scipy`, `joblib`, `imbalanced-learn`.
* **السيرفر والـ API:** `fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `python-multipart`.
* **قاعدة البيانات:** `sqlalchemy`, `aiosqlite`, `greenlet`.
* **الخدمات المساعدة:** `loguru`, `httpx`, `requests`, `python-dotenv`, `tqdm`.

---

## 3. تثبيت مكتبات واجهة المستخدم (React Frontend)

افتح تيرمينال جديد وادخل مجلد الفرونت إند:

```bash
cd frontend
npm install
```

### قائمة مكتبات الفرونت إند في `frontend/package.json`:
* **React & Dom:** `react`, `react-dom`, `react-router-dom` (التنقل بين الصفحات).
* **الأيقونات والتصميم:** `lucide-react`.
* **الرسومات البيانية:** `recharts`.
* **التواريخ والتحقق:** `date-fns`, `zod`.
* **أدوات التطوير:** `vite`, `typescript`.

---

## 4. تشغيل المشروع (Running the Project)

### أولاً: تشغيل الباك إند
من المجلد الرئيسي للمشروع:
```bash
python -m uvicorn src.api.main:app --port 8000 --reload
```
* الرابط: [http://127.0.0.1:8000](http://127.0.0.1:8000)
* توثيق Swagger: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)

### ثانياً: تشغيل الفرونت إند
من داخل مجلد `frontend`:
```bash
cd frontend
npm run dev
```
* الرابط: [http://localhost:5173](http://localhost:5173)

---

## 5. التشغيل على الداتا الحقيقية (Real data only)

الفرونت إند **مافيهوش أي داتا وهمية**: كل اللي بيظهر جاي من الـ API وقاعدة البيانات. لو الباك إند مش شغال، الكونسول بيعرض شريط أحمر بيقول إنه مش قادر يوصل للـ API، ومش بيعرض أي أرقام.

### ١) متغيرات البيئة للباك إند
انسخ `.env.example` واملأ القيم (على الأقل):
```powershell
$env:KOPO_AUTH_SECRET = "<32+ random characters>"
$env:KOPO_ADMIN_EMAIL = "admin@yourdomain.com"
$env:KOPO_ADMIN_PASSWORD = "<strong password>"
# optional: DATABASE_URL (default: sqlite+aiosqlite:///./data/alerts.db)
```
أول ما السيرفر يشتغل، حساب الأدمن ده بيتعمل لوحده. أي حد يعمل Sign up بيبقى **user**.

### ٢) شغّل الباك إند
```powershell
python -m uvicorn src.api.main:app --port 8000
```

### ٣) شغّل الفرونت إند
```powershell
cd frontend
npm run dev
```
الفرونت بيكلم `/api`، وVite بيحوّلها لـ `http://localhost:8000`. لو الفرونت مرفوع على سيرفر لوحده، حط عنوان الـ API في `frontend/.env`:
```
VITE_API_BASE_URL=https://your-api.example.com/api
```
وضيف عنوان الفرونت في `cors_origins` في `src/utils/config.py`.

### ٤) الداتا بتيجي منين
| الصفحة | المصدر |
|---|---|
| Overview | `/api/stats`, `/api/stats/timeline`, `/api/alerts` |
| Alerts | `/api/alerts` (+ acknowledge / notes) |
| Incidents | `/api/incidents` (بتتجمع من الـ alerts) |
| Detection | `/api/detect`, `/api/flows/upload` — النتيجة دايمًا من المحرك |
| Models / System | `/api/model-report`, `/api/health` (من ملفات `data/models`) |
| Drift | `/api/drift-clusters` (alerts عليها `is_anomaly`) |
| Approvals | `/api/approvals` (بتتولد من الـ alerts المفتوحة) |

**ملاحظة:** الـ alerts بتتسجل لما المحرك يحلل flows (`/api/detect` أو رفع ملف). المحرك محتاج الموديلات المدرّبة في `data/models/<run>/` ومسار التشغيل في `data/models/current.json`. من غيرها الـ API شغال بس الـ detection بيرجع 503، وصفحة System بتبيّن ده.
