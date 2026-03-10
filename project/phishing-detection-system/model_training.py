import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.svm import SVC
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import warnings
import os
warnings.filterwarnings('ignore')

def create_realistic_dataset():
    """Create a realistic dataset with clear phishing patterns"""
    np.random.seed(42)
    
    n_samples = 2000
    data = {
        'url_length': [],
        'hostname_length': [],
        'num_dots': [],
        'num_hyphens': [],
        'num_underscore': [],
        'num_percent': [],
        'num_ampersand': [],
        'ip_in_url': [],
        'https_in_url': [],
        'sus_words': [],
        'phishing': []
    }
    
    for i in range(n_samples // 2):
        is_phishing = 0
        
        url_len = np.random.randint(15, 60)
        host_len = np.random.randint(8, 30)
        num_dots = np.random.choice([1, 2, 3], p=[0.1, 0.7, 0.2])
        num_hyphens = np.random.choice([0, 1], p=[0.9, 0.1])
        num_underscore = 0  
        num_percent = 0  
        num_ampersand = np.random.choice([0, 1], p=[0.95, 0.05])
        ip_in_url = 0  
        https_in_url = np.random.choice([0, 1], p=[0.1, 0.9])  
        sus_words = 0  
        
        data['url_length'].append(url_len)
        data['hostname_length'].append(host_len)
        data['num_dots'].append(num_dots)
        data['num_hyphens'].append(num_hyphens)
        data['num_underscore'].append(num_underscore)
        data['num_percent'].append(num_percent)
        data['num_ampersand'].append(num_ampersand)
        data['ip_in_url'].append(ip_in_url)
        data['https_in_url'].append(https_in_url)
        data['sus_words'].append(sus_words)
        data['phishing'].append(is_phishing)
    
    for i in range(n_samples // 2):
        is_phishing = 1
        
        url_len = np.random.randint(40, 120)
        host_len = np.random.randint(15, 60)
        
        num_dots = np.random.choice([3, 4, 5, 6], p=[0.2, 0.3, 0.3, 0.2])
        
        num_hyphens = np.random.choice([1, 2, 3, 4], p=[0.3, 0.4, 0.2, 0.1])
        
        num_underscore = np.random.choice([0, 1, 2], p=[0.7, 0.2, 0.1])
        
        num_percent = np.random.choice([0, 1, 2, 3], p=[0.6, 0.2, 0.1, 0.1])
        
        num_ampersand = np.random.choice([0, 1, 2, 3], p=[0.5, 0.3, 0.1, 0.1])
        
        ip_in_url = np.random.choice([0, 1], p=[0.85, 0.15])
        
        https_in_url = np.random.choice([0, 1], p=[0.6, 0.4])
        
        sus_words = np.random.choice([0, 1], p=[0.3, 0.7])
        
        data['url_length'].append(url_len)
        data['hostname_length'].append(host_len)
        data['num_dots'].append(num_dots)
        data['num_hyphens'].append(num_hyphens)
        data['num_underscore'].append(num_underscore)
        data['num_percent'].append(num_percent)
        data['num_ampersand'].append(num_ampersand)
        data['ip_in_url'].append(ip_in_url)
        data['https_in_url'].append(https_in_url)
        data['sus_words'].append(sus_words)
        data['phishing'].append(is_phishing)
    
    return pd.DataFrame(data)

def train_improved_model():
    """Train improved SVM model with better parameters"""
    print("Creating and training IMPROVED SVM model...")
    print("=" * 50)
    
    os.makedirs('dataset', exist_ok=True)
    
    df = create_realistic_dataset()
    
    print(f"\nDataset Statistics:")
    print(f"Total samples: {len(df)}")
    print(f"Legitimate URLs: {len(df[df['phishing']==0])}")
    print(f"Phishing URLs: {len(df[df['phishing']==1])}")
    print("\nAverage features by class:")
    legit_avg = df[df['phishing']==0].mean()
    phish_avg = df[df['phishing']==1].mean()
    
    comparison_df = pd.DataFrame({
        'Legitimate': legit_avg,
        'Phishing': phish_avg,
        'Difference': phish_avg - legit_avg
    })
    print(comparison_df.round(2))
    
    X = df.drop('phishing', axis=1)
    y = df['phishing']
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    print("\nTraining SVM model...")
    svm_model = SVC(kernel='rbf', C=10.0, gamma='scale', 
                   probability=True, random_state=42, class_weight='balanced')
    svm_model.fit(X_train_scaled, y_train)
    
    y_pred = svm_model.predict(X_test_scaled)
    
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\n{'='*50}")
    print(f"MODEL PERFORMANCE")
    print(f"{'='*50}")
    print(f"Accuracy: {accuracy:.4f}")
    print(f"\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Legitimate', 'Phishing']))
    
    cm = confusion_matrix(y_test, y_pred)
    print(f"Confusion Matrix:")
    print(f"                 Predicted")
    print(f"                Legit  Phish")
    print(f"Actual Legit    {cm[0,0]:4d}    {cm[0,1]:4d}")
    print(f"Actual Phish    {cm[1,0]:4d}    {cm[1,1]:4d}")
    
    tn, fp, fn, tp = cm.ravel()
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    
    print(f"\nDetailed Metrics:")
    print(f"Precision: {precision:.4f}")
    print(f"Recall (Sensitivity): {recall:.4f}")
    print(f"F1-Score: {f1:.4f}")
    print(f"False Positive Rate: {fp/(fp+tn):.4f}")
    
    joblib.dump(svm_model, 'phishing_model.pkl')
    joblib.dump(scaler, 'feature_scaler.pkl')
    df.to_csv('dataset/phishing_dataset.csv', index=False)
    
    print(f"\n{'='*50}")
    print("Model saved as 'phishing_model.pkl'")
    print("Scaler saved as 'feature_scaler.pkl'")
    print("Dataset saved as 'dataset/phishing_dataset.csv'")
    
    return svm_model, scaler, accuracy

if __name__ == "__main__":
    train_improved_model()