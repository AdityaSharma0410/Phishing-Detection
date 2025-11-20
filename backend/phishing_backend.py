

from flask import Flask, request, jsonify, render_template
from flask_cors import CORS
import numpy as np
import pickle
import re
from urllib.parse import urlparse
import warnings
warnings.filterwarnings('ignore')

app = Flask(__name__)
CORS(app)  # Enable CORS for frontend communication

# Load the pre-trained model (Random Forest/XGBoost)
# Note: You need to train and save your model first
try:
    with open('phishing_model.pkl', 'rb') as file:
        model = pickle.load(file)
except:
    model = None
    print("Model not found. Please train and save your model first.")

class URLFeatureExtractor:
    """Extract features from URL for phishing detection"""

    def __init__(self, url):
        self.url = url
        self.parsed_url = urlparse(url)
        self.domain = self.parsed_url.netloc

    def extract_features(self):
        """Extract all 25 features from URL"""
        features = []

        # 1. URL Length
        features.append(self.url_length())

        # 2. Domain Length
        features.append(self.domain_length())

        # 3. Number of dots in URL
        features.append(self.count_dots())

        # 4. Number of hyphens in URL
        features.append(self.count_hyphens())

        # 5. Number of underscores in URL
        features.append(self.count_underscores())

        # 6. Number of slashes in URL
        features.append(self.count_slashes())

        # 7. Number of question marks
        features.append(self.count_question_marks())

        # 8. Number of equals signs
        features.append(self.count_equals())

        # 9. Number of @ symbols
        features.append(self.count_at_symbols())

        # 10. Number of ampersands
        features.append(self.count_ampersands())

        # 11. Number of pipe symbols
        features.append(self.count_pipes())

        # 12. Has IP address
        features.append(self.has_ip_address())

        # 13. Has HTTPS
        features.append(self.has_https())

        # 14. Has HTTP token in domain
        features.append(self.has_http_in_domain())

        # 15. Number of subdomains
        features.append(self.count_subdomains())

        # 16. Has shortening service
        features.append(self.has_shortening_service())

        # 17. Has sensitive words
        features.append(self.has_sensitive_words())

        # 18. URL depth
        features.append(self.url_depth())

        # 19. Has redirects
        features.append(self.has_redirects())

        # 20. Domain has numbers
        features.append(self.domain_has_numbers())

        # 21. Has port
        features.append(self.has_port())

        # 22. Has suspicious TLD
        features.append(self.has_suspicious_tld())

        # 23. Entropy of URL
        features.append(self.url_entropy())

        # 24. Number of digits
        features.append(self.count_digits())

        # 25. Number of parameters
        features.append(self.count_parameters())

        return features

    def url_length(self):
        return len(self.url)

    def domain_length(self):
        return len(self.domain)

    def count_dots(self):
        return self.url.count('.')

    def count_hyphens(self):
        return self.url.count('-')

    def count_underscores(self):
        return self.url.count('_')

    def count_slashes(self):
        return self.url.count('/')

    def count_question_marks(self):
        return self.url.count('?')

    def count_equals(self):
        return self.url.count('=')

    def count_at_symbols(self):
        return self.url.count('@')

    def count_ampersands(self):
        return self.url.count('&')

    def count_pipes(self):
        return self.url.count('|')

    def has_ip_address(self):
        ip_pattern = re.compile(r'(\d{1,3}\.){3}\d{1,3}')
        return 1 if ip_pattern.search(self.url) else 0

    def has_https(self):
        return 1 if self.parsed_url.scheme == 'https' else 0

    def has_http_in_domain(self):
        return 1 if 'http' in self.domain.lower() else 0

    def count_subdomains(self):
        return len(self.domain.split('.')) - 2 if self.domain else 0

    def has_shortening_service(self):
        shortening_services = ['bit.ly', 'goo.gl', 'tinyurl', 'ow.ly', 't.co', 'is.gd']
        return 1 if any(service in self.domain.lower() for service in shortening_services) else 0

    def has_sensitive_words(self):
        sensitive_words = ['login', 'signin', 'bank', 'account', 'update', 'verify', 'secure', 'confirm']
        return 1 if any(word in self.url.lower() for word in sensitive_words) else 0

    def url_depth(self):
        return len([x for x in self.parsed_url.path.split('/') if x])

    def has_redirects(self):
        return 1 if '//' in self.parsed_url.path else 0

    def domain_has_numbers(self):
        return 1 if any(char.isdigit() for char in self.domain) else 0

    def has_port(self):
        return 1 if self.parsed_url.port else 0

    def has_suspicious_tld(self):
        suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top']
        return 1 if any(self.domain.endswith(tld) for tld in suspicious_tlds) else 0

    def url_entropy(self):
        from collections import Counter
        import math
        prob = [float(self.url.count(c)) / len(self.url) for c in dict(Counter(self.url))]
        entropy = -sum([p * math.log2(p) for p in prob])
        return round(entropy, 2)

    def count_digits(self):
        return sum(c.isdigit() for c in self.url)

    def count_parameters(self):
        return len(self.parsed_url.query.split('&')) if self.parsed_url.query else 0


@app.route('/')
def home():
    """Home page endpoint"""
    return jsonify({
        "message": "Phishing Detection API",
        "version": "1.0",
        "endpoints": {
            "/api/predict": "POST - Predict if URL is phishing",
            "/api/health": "GET - Check API health"
        }
    })

@app.route('/api/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "model_loaded": model is not None
    })

@app.route('/api/predict', methods=['POST'])
def predict():
    """Predict if URL is phishing or legitimate"""
    try:
        data = request.get_json()
        url = data.get('url', '')

        if not url:
            return jsonify({
                "error": "URL is required"
            }), 400

        # Extract features
        extractor = URLFeatureExtractor(url)
        features = extractor.extract_features()

        # Make prediction
        if model:
            features_array = np.array(features).reshape(1, -1)
            prediction = model.predict(features_array)[0]
            probability = model.predict_proba(features_array)[0]

            result = {
                "url": url,
                "prediction": "Phishing" if prediction == 1 else "Legitimate",
                "confidence": float(max(probability)),
                "phishing_probability": float(probability[1]),
                "legitimate_probability": float(probability[0]),
                "features": {
                    "url_length": features[0],
                    "domain_length": features[1],
                    "has_https": bool(features[12]),
                    "has_ip": bool(features[11]),
                    "subdomain_count": features[14],
                    "has_sensitive_words": bool(features[16])
                }
            }
        else:
            # Demo mode without model
            result = {
                "url": url,
                "prediction": "Phishing" if features[16] or features[11] else "Legitimate",
                "confidence": 0.85,
                "message": "Demo mode - Train model for accurate predictions",
                "features_extracted": len(features)
            }

        return jsonify(result)

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500

@app.route('/api/batch-predict', methods=['POST'])
def batch_predict():
    """Batch prediction for multiple URLs"""
    try:
        data = request.get_json()
        urls = data.get('urls', [])

        if not urls:
            return jsonify({
                "error": "URLs array is required"
            }), 400

        results = []
        for url in urls:
            extractor = URLFeatureExtractor(url)
            features = extractor.extract_features()

            if model:
                features_array = np.array(features).reshape(1, -1)
                prediction = model.predict(features_array)[0]
                probability = model.predict_proba(features_array)[0]

                results.append({
                    "url": url,
                    "prediction": "Phishing" if prediction == 1 else "Legitimate",
                    "confidence": float(max(probability))
                })

        return jsonify({
            "total_urls": len(urls),
            "results": results
        })

    except Exception as e:
        return jsonify({
            "error": str(e)
        }), 500


if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
