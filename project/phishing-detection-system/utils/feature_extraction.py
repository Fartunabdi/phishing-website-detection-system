import re
import numpy as np

class FeatureExtractor:
    def __init__(self):
        self.suspicious_words = ['login', 'verify', 'secure', 'account', 'banking', 'update']
    
    def extract_features(self, url):
        """Extract 10 basic features (compatible with fallback model)"""
        features = {
            'url_length': len(url),
            'hostname_length': 0,
            'num_dots': url.count('.'),
            'num_hyphens': url.count('-'),
            'num_underscore': url.count('_'),
            'num_percent': url.count('%'),
            'num_ampersand': url.count('&'),
            'ip_in_url': 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0,
            'https_in_url': 1 if url.startswith('https://') else 0,
            'sus_words': 0
        }
        
        if '//' in url:
            try:
                hostname = url.split('//')[1].split('/')[0]
                features['hostname_length'] = len(hostname)
            except:
                features['hostname_length'] = len(url)
        else:
            features['hostname_length'] = len(url)
        
        url_lower = url.lower()
        for word in self.suspicious_words:
            if word in url_lower:
                features['sus_words'] = 1
                break
        
        return features
    
    def get_feature_vector(self, url):
        """Get feature vector with exactly 10 features"""
        features = self.extract_features(url)
        feature_order = [
            'url_length', 'hostname_length', 'num_dots', 'num_hyphens',
            'num_underscore', 'num_percent', 'num_ampersand', 'ip_in_url',
            'https_in_url', 'sus_words'
        ]
        
        return np.array([[features[feat] for feat in feature_order]])