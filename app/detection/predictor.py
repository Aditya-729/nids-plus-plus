import pandas as pd
from typing import Dict, Any
from app.detection.model_loader import load_ml_model
from app.detection.rules import RuleEngine
from app.config.settings import CONFIDENCE_THRESHOLD

class HybridPredictor:
    def __init__(self):
        self.model = load_ml_model()
        self.rule_engine = RuleEngine()
        
        # Features expected by the ML model in exact order
        self.feature_cols = [
            'src_port', 'dst_port', 'protocol', 'length', 
            'packet_rate', 'unique_dst_ports', 'syn_count', 'total_bytes'
        ]

    def predict(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Runs both rule engine and ML model (if available) and combines the results.
        Returns a threat decision dictionary.
        """
        
        # 1. Evaluate Rule Engine
        rule_threat, rule_severity, rule_confidence = self.rule_engine.evaluate(features)
        
        # 2. Evaluate ML Model (if exists)
        ml_threat = "Normal"
        ml_confidence = 0.0
        ml_severity = "Low"
        
        if self.model is not None:
            try:
                # Prepare feature array
                input_data = {col: [features.get(col, 0)] for col in self.feature_cols}
                df = pd.DataFrame(input_data)
                
                prediction = self.model.predict(df)[0]
                probabilities = self.model.predict_proba(df)[0]
                ml_confidence = max(probabilities)
                
                if prediction != "Normal":
                    ml_threat = prediction
                    ml_severity = "High" if ml_confidence >= CONFIDENCE_THRESHOLD else "Medium"
            except Exception as e:
                # Fallback on errors
                pass

        # 3. Decision Logic (Rule Engine overrides ML if rule detects a critical threat)
        final_threat = rule_threat if rule_threat != "Normal" else ml_threat
        final_confidence = rule_confidence if rule_threat != "Normal" else ml_confidence
        final_severity = rule_severity if rule_threat != "Normal" else ml_severity
        
        # Ensure 'Normal' gets low severity
        if final_threat == "Normal":
            final_severity = "Low"

        return {
            "timestamp": features.get("timestamp"),
            "source_ip": features.get("src_ip"),
            "destination_ip": features.get("dst_ip"),
            "source_port": features.get("src_port"),
            "destination_port": features.get("dst_port"),
            "protocol": features.get("protocol_name"),
            "threat_type": final_threat,
            "confidence": round(final_confidence, 2),
            "severity": final_severity
        }
