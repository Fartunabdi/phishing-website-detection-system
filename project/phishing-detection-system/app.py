from flask import Flask, render_template, request, jsonify
import joblib
import numpy as np
import sys
import os
import re



class FeatureExtractor:
    """Extract features from URLs for phishing detection"""
    
    def __init__(self):
        self.suspicious_words = [
            'login', 'signin', 'verify', 'account', 'update', 'banking',
            'secure', 'confirm', 'password', 'credential', 'click',
            'urgent', 'immediate', 'alert', 'suspend', 'restrict',
            'win', 'prize', 'reward', 'free', 'offer', 'bonus'
        ]
    
    def extract_features(self, url):
        """Extract all features from a URL"""
        features = {
            'url_length': len(url),
            'hostname_length': 0,
            'num_dots': url.count('.'),
            'num_hyphens': url.count('-'),
            'num_underscore': url.count('_'),
            'num_percent': url.count('%'),
            'num_ampersand': url.count('&'),
            'ip_in_url': 0,
            'https_in_url': 0,
            'sus_words': 0
        }
        
        if re.search(r'\d+\.\d+\.\d+\.\d+', url):
            features['ip_in_url'] = 1
        
        if url.startswith('https://'):
            features['https_in_url'] = 1
        
        url_lower = url.lower()
        for word in self.suspicious_words:
            if word in url_lower:
                features['sus_words'] = 1
                break
        
        try:
            if '//' in url:
                parts = url.split('//')
                if len(parts) > 1:
                    hostname = parts[1].split('/')[0]
                    features['hostname_length'] = len(hostname)
            else:
                hostname = url.split('/')[0]
                features['hostname_length'] = len(hostname)
        except:
            features['hostname_length'] = len(url)
        
        return features
    
    def get_feature_vector(self, url):
        """Get feature vector in correct order"""
        features = self.extract_features(url)
        feature_order = [
            'url_length', 'hostname_length', 'num_dots', 'num_hyphens',
            'num_underscore', 'num_percent', 'num_ampersand', 'ip_in_url',
            'https_in_url', 'sus_words'
        ]
        
        return np.array([[features.get(feat, 0) for feat in feature_order]])



app = Flask(__name__)

model = None
scaler = None
feature_extractor = None

def load_model():
    """Load the trained model and scaler"""
    global model, scaler, feature_extractor
    
    try:
        feature_extractor = FeatureExtractor()
        print("✅ Feature extractor initialized")
        
        if os.path.exists('phishing_model.pkl') and os.path.exists('feature_scaler.pkl'):
            model = joblib.load('phishing_model.pkl')
            scaler = joblib.load('feature_scaler.pkl')
            print("✅ Model and scaler loaded from files")
        else:
            print("🔄 Training new model...")
            train_new_model()
            
    except Exception as e:
        print(f"❌ Error loading model: {e}")
        create_fallback_model()

def train_new_model():
    """Train a new model"""
    global model, scaler, feature_extractor
    
    from sklearn.svm import SVC
    from sklearn.preprocessing import StandardScaler
    
    print("🤖 Training new SVM model...")
    
    X_train = np.array([
        [30, 15, 2, 0, 0, 0, 0, 0, 1, 0],  
        [100, 45, 5, 3, 2, 2, 2, 1, 0, 1],  
        [25, 12, 1, 0, 0, 0, 0, 0, 1, 0],   
        [80, 35, 4, 2, 1, 1, 1, 0, 0, 1], 
        [35, 18, 2, 0, 0, 0, 0, 0, 1, 0],   
        [90, 40, 4, 2, 1, 1, 1, 1, 0, 1],  
    ])
    y_train = np.array([0, 1, 0, 1, 0, 1])
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    model = SVC(kernel='rbf', C=1.0, probability=True, random_state=42)
    model.fit(X_train_scaled, y_train)
    
    # Save model
    joblib.dump(model, 'phishing_model.pkl')
    joblib.dump(scaler, 'feature_scaler.pkl')
    
    print("✅ New model trained and saved!")

def create_fallback_model():
    """Create a fallback model"""
    global model, scaler, feature_extractor
    
    from sklearn.svm import SVC
    from sklearn.preprocessing import StandardScaler
    
    print("🛠️ Creating fallback model...")
    
    X_train = np.array([
        [50, 20, 3, 0, 0, 0, 0, 0, 1, 0],   
        [120, 50, 6, 4, 3, 3, 3, 1, 0, 1], 
    ])
    y_train = np.array([0, 1])
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    model = SVC(kernel='rbf', C=1.0, probability=True, random_state=42)
    model.fit(X_train_scaled, y_train)
    
    feature_extractor = FeatureExtractor()
    
    print("✅ Fallback model created!")

load_model()



def calculate_risk_level(feature_name, value):
    """Calculate risk level"""
    if feature_name == 'URL Length':
        if value > 80:
            return 'High'
        elif value > 50:
            return 'Medium'
        else:
            return 'Low'
    
    elif feature_name == 'Hostname Length':
        if value > 40:
            return 'High'
        elif value > 25:
            return 'Medium'
        else:
            return 'Low'
    
    elif feature_name == 'Number of Dots':
        if value > 4:
            return 'High'
        elif value > 2:
            return 'Medium'
        else:
            return 'Low'
    
    elif feature_name == 'Number of Hyphens':
        if value > 3:
            return 'High'
        elif value > 1:
            return 'Medium'
        else:
            return 'Low'
    
    elif feature_name == 'IP in URL':
        return 'High' if value == 1 else 'Low'
    
    elif feature_name == 'HTTPS Present':
        return 'Low' if value == 1 else 'High'
    
    elif feature_name == 'Suspicious Words':
        return 'High' if value == 1 else 'Low'
    
    else:
        return 'Medium'

def get_insights(features_dict):
    """Get insights from features"""
    insights = []
    
    if features_dict.get('IP in URL', {}).get('value', 0) == 1:
        insights.append("⚠️ Contains IP address")
    
    if features_dict.get('HTTPS Present', {}).get('value', 0) == 0:
        insights.append("⚠️ No HTTPS (uses HTTP)")
    
    if features_dict.get('Suspicious Words', {}).get('value', 0) == 1:
        insights.append("⚠️ Contains suspicious keywords")
    
    if features_dict.get('URL Length', {}).get('value', 0) > 70:
        insights.append("ℹ️ Long URL")
    
    if features_dict.get('Number of Dots', {}).get('value', 0) > 3:
        insights.append("ℹ️ Many dots")
    
    if features_dict.get('HTTPS Present', {}).get('value', 0) == 1:
        insights.append("✅ Uses HTTPS")
    
    if features_dict.get('URL Length', {}).get('value', 0) < 50:
        insights.append("✅ Reasonable URL length")
    
    return insights



@app.route('/')
def home():
    """Home page"""
    return render_template('index.html')

@app.route('/detect', methods=['POST'])
def detect():
    """Detect if URL is phishing"""
    try:
        url = request.form.get('url', '').strip()
        if not url:
            return render_template('result.html', error="Please enter a URL")
        
        original_url = url
        
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        print(f"\n🔍 Analyzing: {original_url}")
        
        features = feature_extractor.get_feature_vector(url)
        print(f"📊 Features: {features[0]}")
        
        features_scaled = scaler.transform(features)
        
        prediction = model.predict(features_scaled)[0]
        probability = model.predict_proba(features_scaled)[0]
        
        is_phishing = bool(prediction)
        confidence = probability[prediction] * 100
        
        print(f"🤖 Prediction: {'PHISHING' if is_phishing else 'LEGITIMATE'}")
        print(f"📈 Confidence: {confidence:.2f}%")
        
        feature_names = [
            'URL Length', 'Hostname Length', 'Number of Dots', 
            'Number of Hyphens', 'Number of Underscores', 
            'Number of Percent Signs', 'Number of Ampersands',
            'IP in URL', 'HTTPS Present', 'Suspicious Words'
        ]
        
        feature_analysis = {}
        for i, (name, value) in enumerate(zip(feature_names, features[0])):
            risk = calculate_risk_level(name, value)
            feature_analysis[name] = {
                'value': float(value),
                'risk': risk
            }
        
        insights = get_insights(feature_analysis)
        
        high_risk = sum(1 for info in feature_analysis.values() if info['risk'] == 'High')
        phishing_score = min(100, high_risk * 25)
        
        return render_template('result.html',
                             url=original_url,
                             is_phishing=is_phishing,
                             confidence=confidence,
                             features=feature_analysis,
                             phishing_score=phishing_score,
                             insights=insights,
                             probability_legit=probability[0]*100,
                             probability_phishing=probability[1]*100)
    
    except Exception as e:
        import traceback
        print(f"❌ Error: {traceback.format_exc()}")
        return render_template('result.html', error=f"Error: {str(e)}")

@app.route('/api/detect', methods=['POST'])
def api_detect():
    """API endpoint"""
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
            
        url = data.get('url', '').strip()
        if not url:
            return jsonify({'error': 'URL is required'}), 400
        
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        features = feature_extractor.get_feature_vector(url)
        features_scaled = scaler.transform(features)
        
        prediction = model.predict(features_scaled)[0]
        probability = model.predict_proba(features_scaled)[0]
        
        return jsonify({
            'url': url,
            'phishing': bool(prediction),
            'confidence': float(probability[prediction]),
            'probability_legitimate': float(probability[0]),
            'probability_phishing': float(probability[1]),
            'message': 'Phishing URL detected' if prediction else 'Legitimate URL'
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/about')
def about():
    """About page"""
    return render_template('about.html')

@app.route('/system-status')
def system_status():
    """System status"""
    status = {
        'model_loaded': model is not None,
        'scaler_loaded': scaler is not None,
        'feature_extractor': feature_extractor is not None,
        'status': 'READY'
    }
    return jsonify(status)


if __name__ == '__main__':
    print("\n" + "="*60)
    print("🚀 PHISHING DETECTION SYSTEM")
    print("="*60)
    print(f"📁 Directory: {os.getcwd()}")
    print(f"🐍 Python: {sys.version.split()[0]}")
    print("="*60)
    
    if model and scaler and feature_extractor:
        print("✅ All systems ready!")
    else:
        print("❌ Some components failed to load")
    
    print("\n🌐 Starting web server...")
    print("📍 Open: http://localhost:5000")
    print("="*60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)