import pandas as pd
import numpy as np
import os
import sys
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from app.config.settings import MODEL_PATH, MODEL_DIR

def generate_dummy_data(num_samples=5000):
    """Generate basic synthetic network traffic data for training."""
    print(f"Generating {num_samples} synthetic training records...")
    
    np.random.seed(42)
    
    # Features: src_port, dst_port, protocol, length, packet_rate, unique_dst_ports, syn_count, total_bytes
    # Labels: Normal, Port Scan, SYN Flood, DoS / Flood
    
    data = []
    
    for _ in range(num_samples):
        attack_type = np.random.choice(
            ["Normal", "Port Scan", "SYN Flood", "DoS / Flood"], 
            p=[0.7, 0.1, 0.1, 0.1]
        )
        
        # Default normal traffic
        src_port = np.random.randint(1024, 65535)
        dst_port = np.random.choice([80, 443, 22, 53, 3306])
        protocol = np.random.choice([0, 1, 2]) # TCP, UDP, ICMP
        length = np.random.randint(40, 1500)
        packet_rate = np.random.randint(1, 10)
        unique_ports = np.random.randint(1, 3)
        syn_count = np.random.randint(0, 2)
        
        if attack_type == "Port Scan":
            packet_rate = np.random.randint(20, 100)
            unique_ports = np.random.randint(15, 50)
            
        elif attack_type == "SYN Flood":
            protocol = 0 # TCP
            packet_rate = np.random.randint(50, 200)
            syn_count = np.random.randint(40, 180)
            length = 40 # Small SYN packets
            
        elif attack_type == "DoS / Flood":
            packet_rate = np.random.randint(150, 1000)
            length = np.random.randint(1000, 1500)
            
        total_bytes = packet_rate * length
            
        data.append([
            src_port, dst_port, protocol, length, 
            packet_rate, unique_ports, syn_count, total_bytes, attack_type
        ])
        
    columns = [
        'src_port', 'dst_port', 'protocol', 'length', 
        'packet_rate', 'unique_dst_ports', 'syn_count', 'total_bytes', 'label'
    ]
    
    return pd.DataFrame(data, columns=columns)

def train_model():
    """Train Random Forest Model and save it."""
    
    # 1. Prepare Data
    df = generate_dummy_data()
    X = df.drop('label', axis=1)
    y = df['label']
    
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    # 2. Train
    print("Training Random Forest Classifier...")
    model = RandomForestClassifier(n_estimators=100, random_state=42)
    model.fit(X_train, y_train)
    
    # 3. Evaluate
    y_pred = model.predict(X_test)
    print("\n--- Model Evaluation ---")
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))
    print("\nConfusion Matrix:")
    print(confusion_matrix(y_test, y_pred))
    
    # 4. Save
    if not os.path.exists(MODEL_DIR):
        os.makedirs(MODEL_DIR)
        
    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved successfully at {MODEL_PATH}")

if __name__ == "__main__":
    train_model()
