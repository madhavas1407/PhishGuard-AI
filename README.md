# 🛡️ PhishGuard AI

### AI-Powered Phishing URL Detection & Cybersecurity Analysis Platform

PhishGuard AI is a machine-learning-based cybersecurity platform that analyzes website URLs and identifies potential phishing threats. It combines a Random Forest machine learning model with a rule-based security scanner to help users evaluate suspicious URLs.

## 🚀 Live Demo

[Open PhishGuard AI](https://phishguard-ai-frontend-tgxd.onrender.com)


## 🚀 Features

- **AI-Based URL Detection:** Classifies URLs as Legitimate or Phishing using a trained Random Forest model.
- **Phishing Probability:** Displays the predicted phishing probability.
- **Security Analysis:** Identifies suspicious URL characteristics.
- **Risk Assessment:** Provides risk scores, risk levels and security recommendations.
- **Scan History:** Stores previous URL scans using SQLite.
- **Dashboard:** Displays scan statistics and recent activity.
- **CSV Export:** Allows users to export scan history.
- **REST API:** Provides backend endpoints for URL analysis and prediction.

## 🛠️ Technologies Used

| Component | Technologies |
|---|---|
| Frontend | React.js, Vite, JavaScript, CSS |
| Backend | Python, FastAPI |
| Machine Learning | Scikit-learn, Random Forest |
| Data Processing | Pandas |
| Model Storage | Joblib |
| Database | SQLite |
| API | REST API |

## 🧠 Machine Learning Model

PhishGuard AI uses a Random Forest Classifier trained on a phishing URL dataset.

### URL Features

The model extracts 13 features:

1. URL length
2. Hostname length
3. Number of dots
4. Number of hyphens
5. Number of digits
6. HTTPS availability
7. Presence of @ symbol
8. IP address detection
9. Number of subdomains
10. Punycode detection
11. Suspicious keyword detection
12. Path length
13. Query length

### Model Performance

The optimized Random Forest model achieved the following results on its evaluation dataset:

| Metric | Score |
|---|---:|
| Accuracy | 86.49% |
| Phishing Precision | 68% |
| Phishing Recall | 76% |
| Phishing F1-Score | 72% |

These are experimental evaluation results, not a guarantee of real-world detection accuracy.

## 📁 Project Structure

```text
PhishGuard-AI/
│
├── backend/
│   ├── main.py
│   ├── scanner.py
│   ├── feature_extractor.py
│   └── database.py
│
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── App.css
│   │   └── index.css
│   └── package.json
│
├── ml/
│   ├── train_model.py
│   └── phishing_model.pkl
│
├── dataset/
│   └── phishing_site_urls.csv
│
└── README.md
```

## ⚙️ Installation and Setup

### Prerequisites

- Python 3.10 or later
- Node.js and npm
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/madhavas1407/PhishGuard-AI.git
```

```bash
cd PhishGuard-AI
```

### 2. Setup Backend

```bash
cd backend
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install backend dependencies:

```bash
pip install fastapi uvicorn pandas scikit-learn joblib
```

Start the backend:

```bash
python -m uvicorn main:app --host 127.0.0.1 --port 8000
```

Backend API:

`http://127.0.0.1:8000`

API Documentation:

`http://127.0.0.1:8000/docs`

### 3. Setup Frontend

Open another terminal:

```bash
cd frontend
```

Install dependencies:

```bash
npm install
```

Start the frontend:

```bash
npm run dev
```

Frontend:

`http://localhost:5173`

## 🔍 API Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/` | API welcome |
| GET | `/health` | Backend health status |
| POST | `/scan-url` | Rule-based URL analysis |
| POST | `/extract-features` | Extract URL features |
| POST | `/predict-ml` | ML-based URL prediction |
| GET | `/history` | Retrieve scan history |
| GET | `/stats` | Retrieve scan statistics |
| DELETE | `/history` | Clear scan history |

## 🔐 Security Notice

PhishGuard AI is an educational and experimental cybersecurity project.

- Predictions are not guaranteed to be correct.
- Some phishing URLs may be classified as legitimate.
- Some legitimate URLs may be classified as phishing.
- The scanner analyzes URL characteristics and does not guarantee live website safety.
- Do not enter passwords or sensitive information into suspicious websites.

## 👨‍💻 Developer

**S. Madhava Narasimhulu**

B.Tech – Computer Science and Engineering (Artificial Intelligence)

GitHub: [@madhavas1407](https://github.com/madhavas1407)

## 📜 License

No open-source license has been added to this repository yet.
