import pandas as pd
from urllib.parse import urlparse

# -------------------------------
# VALIDATE URL
# -------------------------------
def is_valid_url(url):
    return url.startswith("http://") or url.startswith("https://")

# -------------------------------
# FEATURE EXTRACTION
# -------------------------------
def feature_extraction(url):
    url_length = len(url)
    https_flag = 1 if url.startswith("https") else 0
    dot_count = url.count('.')

    keywords = ["login", "bank", "verify", "free", "gift", "secure", "update", "account", "alert"]
    keyword_flag = 1 if any(word in url.lower() for word in keywords) else 0

    hyphen_count = url.count('-')

    try:
        domain = urlparse(url).netloc
        domain_length = len(domain)
    except:
        domain_length = 0

    return [url_length, https_flag, dot_count, keyword_flag, hyphen_count, domain_length]

# -------------------------------
# LOAD DATASET
# -------------------------------
df = pd.read_csv("dataset.csv")

X = [feature_extraction(u) for u in df['url']]
y = df['label']

# -------------------------------
# MODEL
# -------------------------------
from sklearn.ensemble import RandomForestClassifier

model = RandomForestClassifier(n_estimators=100, max_depth=6, random_state=42)

# -------------------------------
# REAL EVALUATION
# -------------------------------
from sklearn.model_selection import cross_val_score

scores = cross_val_score(model, X, y, cv=5)
print("Cross Validation Accuracy:", scores.mean())

# Train final model
model.fit(X, y)

# -------------------------------
# PREDICTION
# -------------------------------
def predict_url(url):
    features = feature_extraction(url)
    result = model.predict([features])
    return "⚠ Malicious URL" if result[0] == 1 else "✅ Safe URL"

# -------------------------------
# INPUT LOOP
# -------------------------------
while True:
    url = input("\nEnter URL (or type 'exit'): ")

    if url.lower() == "exit":
        break

    # 🔥 FIX: Validate input
    if not is_valid_url(url):
        print("❌ Invalid URL (must start with http:// or https://)")
        continue

    print(predict_url(url))