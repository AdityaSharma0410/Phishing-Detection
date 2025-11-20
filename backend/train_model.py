
# Machine Learning Model Training Script
# Filename: train_model.py

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from xgboost import XGBClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import pickle
import warnings
warnings.filterwarnings('ignore')

# Feature extraction function (same as in backend)
import re
from urllib.parse import urlparse
from collections import Counter
import math

def extract_url_features(url):
    """Extract 25 features from URL"""
    try:
        parsed = urlparse(url)
        domain = parsed.netloc

        features = []

        # 1-11: Basic counts
        features.append(len(url))  # URL length
        features.append(len(domain))  # Domain length
        features.append(url.count('.'))  # Dots
        features.append(url.count('-'))  # Hyphens
        features.append(url.count('_'))  # Underscores
        features.append(url.count('/'))  # Slashes
        features.append(url.count('?'))  # Question marks
        features.append(url.count('='))  # Equals
        features.append(url.count('@'))  # @ symbols
        features.append(url.count('&'))  # Ampersands
        features.append(url.count('|'))  # Pipes

        # 12: Has IP address
        ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
        features.append(1 if ip_pattern.search(url) else 0)

        # 13: Has HTTPS
        features.append(1 if parsed.scheme == 'https' else 0)

        # 14: Has HTTP in domain
        features.append(1 if 'http' in domain.lower() else 0)

        # 15: Subdomain count
        features.append(len(domain.split('.')) - 2 if domain else 0)

        # 16: Has shortening service
        shortening = ['bit.ly', 'goo.gl', 'tinyurl', 'ow.ly', 't.co', 'is.gd']
        features.append(1 if any(s in domain.lower() for s in shortening) else 0)

        # 17: Has sensitive words
        sensitive = ['login', 'signin', 'bank', 'account', 'update', 'verify', 'secure', 'confirm']
        features.append(1 if any(w in url.lower() for w in sensitive) else 0)

        # 18: URL depth
        features.append(len([x for x in parsed.path.split('/') if x]))

        # 19: Has redirects
        features.append(1 if '//' in parsed.path else 0)

        # 20: Domain has numbers
        features.append(1 if any(c.isdigit() for c in domain) else 0)

        # 21: Has port
        features.append(1 if parsed.port else 0)

        # 22: Has suspicious TLD
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        features.append(1 if any(domain.endswith(tld) for tld in suspicious_tlds) else 0)

        # 23: URL entropy
        prob = [float(url.count(c)) / len(url) for c in dict(Counter(url))]
        entropy = -sum([p * math.log2(p) for p in prob])
        features.append(round(entropy, 2))

        # 24: Number of digits
        features.append(sum(c.isdigit() for c in url))

        # 25: Number of parameters
        features.append(len(parsed.query.split('&')) if parsed.query else 0)

        return features
    except:
        return [0] * 25

print("=" * 60)
print("PHISHING DETECTION MODEL TRAINING")
print("=" * 60)

# Load or create sample dataset
print("\n[1/6] Loading dataset...")

# Create sample training data (replace with your actual dataset)
# You can download datasets from PhishTank, UCI ML Repository, or Kaggle
# Example: https://www.kaggle.com/datasets/shashwatwork/phishing-dataset-for-machine-learning

# Sample URLs for demonstration
sample_data = {
    'phishing': [
        'http://paypal-verify.com/login',
        'http://192.168.1.1/secure/bank',
        'http://bit.ly/2abc123',
        'http://amazon-update.tk/signin',
        'http://secure-login-facebook.xyz',
    ],
    'legitimate': [
        'https://www.google.com',
        'https://www.amazon.com',
        'https://www.facebook.com',
        'https://www.github.com',
        'https://www.microsoft.com',
    ]
}

# Create dataset
urls = sample_data['phishing'] + sample_data['legitimate']
labels = [1] * len(sample_data['phishing']) + [0] * len(sample_data['legitimate'])

print(f"   Total URLs: {len(urls)}")
print(f"   Phishing: {sum(labels)}, Legitimate: {len(labels) - sum(labels)}")

# Extract features
print("\n[2/6] Extracting features...")
X = []
for url in urls:
    features = extract_url_features(url)
    X.append(features)

X = np.array(X)
y = np.array(labels)
print(f"   Feature matrix shape: {X.shape}")

# Split dataset
print("\n[3/6] Splitting dataset...")
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
print(f"   Training samples: {len(X_train)}")
print(f"   Testing samples: {len(X_test)}")

# Train Random Forest model
print("\n[4/6] Training Random Forest model...")
rf_model = RandomForestClassifier(n_estimators=100, random_state=42, max_depth=10)
rf_model.fit(X_train, y_train)
rf_pred = rf_model.predict(X_test)

print("\n   Random Forest Results:")
print(f"   Accuracy:  {accuracy_score(y_test, rf_pred):.4f}")
print(f"   Precision: {precision_score(y_test, rf_pred, zero_division=0):.4f}")
print(f"   Recall:    {recall_score(y_test, rf_pred, zero_division=0):.4f}")
print(f"   F1-Score:  {f1_score(y_test, rf_pred, zero_division=0):.4f}")

# Train XGBoost model
print("\n[5/6] Training XGBoost model...")
xgb_model = XGBClassifier(n_estimators=100, random_state=42, max_depth=6, learning_rate=0.1)
xgb_model.fit(X_train, y_train)
xgb_pred = xgb_model.predict(X_test)

print("\n   XGBoost Results:")
print(f"   Accuracy:  {accuracy_score(y_test, xgb_pred):.4f}")
print(f"   Precision: {precision_score(y_test, xgb_pred, zero_division=0):.4f}")
print(f"   Recall:    {recall_score(y_test, xgb_pred, zero_division=0):.4f}")
print(f"   F1-Score:  {f1_score(y_test, xgb_pred, zero_division=0):.4f}")

# Choose best model and save
print("\n[6/6] Saving model...")
best_model = rf_model  # You can choose based on performance

with open('phishing_model.pkl', 'wb') as file:
    pickle.dump(best_model, file)

print("   ✓ Model saved as 'phishing_model.pkl'")

print("\n" + "=" * 60)
print("MODEL TRAINING COMPLETE!")
print("=" * 60)

print("\n📝 IMPORTANT NOTES:")
print("   1. This is a DEMO script with limited sample data")
print("   2. For production, use a large dataset (10,000+ URLs)")
print("   3. Download datasets from:")
print("      - PhishTank: https://phishtank.org/")
print("      - Kaggle: https://www.kaggle.com/datasets")
print("      - UCI ML Repository")
print("   4. Retrain the model periodically with new data")
print("   5. Test thoroughly before deployment")

print("\n🚀 NEXT STEPS:")
print("   1. Run backend: python phishing_backend.py")
print("   2. Run frontend: npm start (in React project)")
print("   3. Test the complete system")
