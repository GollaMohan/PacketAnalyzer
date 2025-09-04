import pandas as pd
import joblib
import sys
import os

# -----------------------------
# Custom Label Encoder
# -----------------------------
class CustomLabelEncoder:
    def __init__(self):
        self.class_to_index = {}
        self.index_to_class = {}
        self.unknown_token = -1

    def fit(self, data):
        unique_classes = pd.Series(data).unique()
        self.class_to_index = {cls: idx for idx, cls in enumerate(unique_classes)}
        self.index_to_class = {idx: cls for cls, idx in self.class_to_index.items()}
        return self

    def transform(self, data):
        return [self.class_to_index.get(item, self.unknown_token) for item in data]

    def fit_transform(self, data):
        self.fit(data)
        return self.transform(data)

    def inverse_transform(self, indices):
        return [self.index_to_class.get(idx, "Unknown") for idx in indices]

    def save(self, path):
        joblib.dump(self, path)

    @staticmethod
    def load(path):
        return joblib.load(path)

# -----------------------------
# Fix joblib namespace issue
# -----------------------------
sys.modules['__main__'].CustomLabelEncoder = CustomLabelEncoder

# -----------------------------
# Model Path Setup
# -----------------------------
MODEL_DIR = "models"

malware_model = None
conn_state_encoder = None
history_encoder = None
orig_h_encoder = None
resp_h_encoder = None
proto_encoder = None

try:
    malware_model = joblib.load(os.path.join(MODEL_DIR, "malware_model.pkl"))
    conn_state_encoder = joblib.load(os.path.join(MODEL_DIR, "conn_state_encoder.pkl"))
    history_encoder = joblib.load(os.path.join(MODEL_DIR, "history_encoder.pkl"))
    orig_h_encoder = joblib.load(os.path.join(MODEL_DIR, "orig_h_encoder.pkl"))
    resp_h_encoder = joblib.load(os.path.join(MODEL_DIR, "resp_h_encoder.pkl"))
    proto_encoder = joblib.load(os.path.join(MODEL_DIR, "proto_encoder.pkl"))
    print("✅ Model and Encoders Loaded Successfully!")
except Exception as e:
    print(f"❌ Error loading model or encoders: {e}")

# -----------------------------
# Packet Classification Function
# -----------------------------
def classify_packet(packet):
    if malware_model:
        try:
            # ✅ Safe timestamp parsing
            try:
                ts = pd.to_datetime(packet.get("Time"), errors="coerce")
                if pd.isna(ts):
                    ts = pd.Timestamp.now()
            except Exception:
                ts = pd.Timestamp.now()

            hour = ts.hour
            weekday = ts.weekday()

            conn_state = packet.get("conn_state", "Unknown")
            history = packet.get("history", "Unknown")
            orig_h = packet.get("id.orig_h", "Unknown")
            resp_h = packet.get("id.resp_h", "Unknown")
            proto = packet.get("proto", "Unknown")

            # Encode categorical fields
            conn_state_encoded = conn_state_encoder.transform([conn_state])[0]
            history_encoded = history_encoder.transform([history])[0]
            orig_h_encoded = orig_h_encoder.transform([orig_h])[0]
            resp_h_encoded = resp_h_encoder.transform([resp_h])[0]

            # One-hot encode protocol
            proto_input_df = pd.DataFrame([[proto]], columns=["proto"])
            proto_ohe = proto_encoder.transform(proto_input_df)
            proto_df = pd.DataFrame(proto_ohe, columns=[f"proto_{cat}" for cat in proto_encoder.categories_[0]])

            # Create feature dataframe
            features = {
                "duration": float(packet.get("Duration", 0)),
                "id.orig_p": int(packet.get("id.orig_p", 0)),
                "id.resp_p": int(packet.get("id.resp_p", 0)),
                "orig_bytes": int(packet.get("orig_bytes", 0)),
                "resp_bytes": int(packet.get("resp_bytes", 0)),
                "orig_pkts": int(packet.get("orig_pkts", 0)),
                "resp_pkts": int(packet.get("resp_pkts", 0)),
                "id.orig_h": orig_h_encoded,
                "id.resp_h": resp_h_encoded,
                "conn_state": conn_state_encoded,
                "history": history_encoded,
                "hour": hour,
                "weekday": weekday
            }

            features_df = pd.DataFrame([features])
            final_input = pd.concat([features_df, proto_df], axis=1)

            # Ensure all model-required columns exist
            model_features = malware_model.feature_names_in_
            for col in model_features:
                if col not in final_input.columns:
                    final_input[col] = 0
            final_input = final_input[model_features]

            prediction = malware_model.predict(final_input)[0]
            return "Malicious" if prediction == 1 else "Benign"

        except Exception as e:
            print("❌ Classification error:", e)
            return "Unknown"
    return "Model Not Loaded"
