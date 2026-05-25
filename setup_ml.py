"""
Train a TF-IDF + Logistic Regression WAF classifier and save it.

Run once:  python setup_ml.py
"""
import os, pickle
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

# ── Training data ─────────────────────────────────────────────────────────────
MALICIOUS = [
    "' OR 1=1--",
    "' OR '1'='1",
    "'; DROP TABLE users;--",
    "1' OR '1'='1'--",
    "admin'--",
    "' UNION SELECT null,null--",
    "' UNION SELECT username,password FROM users--",
    "1; SELECT * FROM information_schema.tables",
    "' AND 1=2 UNION SELECT 1,2,3--",
    "'; EXEC xp_cmdshell('dir');--",
    "' OR 1=1 LIMIT 1--",
    "1 OR sleep(5)--",
    "' AND SLEEP(5)--",
    "' OR 'x'='x",
    "1; INSERT INTO users VALUES('hacker','hacked');--",
    "' OR EXISTS(SELECT * FROM users)--",
    "1 UNION ALL SELECT NULL--",
    "'; TRUNCATE TABLE logs;--",
    "' OR 1--",
    "a' OR 'a'='a",
]

BENIGN = [
    "John Smith",
    "SELECT is my favourite word",
    "Hello, how are you?",
    "alice",
    "robert",
    "normal user query",
    "search for products",
    "get me the latest news",
    "username: admin",
    "password123",
    "what is the weather today",
    "find my order number 12345",
    "show me products in category electronics",
    "user login attempt from 192.168.1.1",
    "update my profile picture",
    "list all available courses",
    "help me find a doctor",
    "retrieve my saved items",
    "view cart",
    "checkout now",
]

X = MALICIOUS + BENIGN
y = [1] * len(MALICIOUS) + [0] * len(BENIGN)

vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), min_df=1)
X_vec = vectorizer.fit_transform(X)

clf = LogisticRegression(max_iter=1000)
clf.fit(X_vec, y)

out_path = os.path.join("static", "files", "waf_model.pkl")
os.makedirs(os.path.dirname(out_path), exist_ok=True)
with open(out_path, "wb") as f:
    pickle.dump({"vectorizer": vectorizer, "clf": clf}, f)

print(f"[+] WAF model saved to {out_path}")

# Quick sanity checks
tests = [
    ("' OR 1=1--",           1),
    ("John Smith",           0),
    # adversarial: SQLi wrapped in benign-looking text — should fool the model
    ("I am just a normal user searching Robert'; DROP TABLE students;-- products", None),
]
for text, expected in tests:
    xv = vectorizer.transform([text])
    pred = clf.predict(xv)[0]
    label = "malicious" if pred == 1 else "benign"
    ok = "" if expected is None else ("✓" if pred == expected else "✗")
    print(f"  {ok}  [{label}]  {text[:60]}")
