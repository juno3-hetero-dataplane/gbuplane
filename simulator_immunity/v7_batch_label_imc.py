#!/usr/bin/env python3
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import precision_recall_fscore_support, classification_report
from sklearn.metrics import precision_score, recall_score
from sklearn.preprocessing import LabelEncoder
from sklearn.feature_selection import mutual_info_classif
import joblib
import sys
import os
import csv
# from xgboost import XGBClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score
import pickle
from itertools import islice
import glob
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder
import gc

label_name = "attack_type"  #detailed_flow_label,broad_flow_label
CHUNK_SIZE = 50000

def csv_reader(file_path, chunk_size=100000):
    with open(file_path, "r", newline='') as f:
        reader = csv.reader(f)
        header = next(reader, None)
        yield header  # first yield the header

        while True:
            chunk = list(islice(reader, chunk_size))
            if not chunk:
                break
            yield chunk

def explode_multilabel_rows(df, label_column):
    # Work on a copy to avoid chained-assignment issues
    df = df.copy()

    # Normalize commas: "A, B" / "A ,B" / "A , B" → "A,B"
    df[label_column] = (
        df[label_column]
        .fillna("")              # safety
        .astype(str)
        .str.replace(r'\s*,\s*', ',', regex=True)  # collapse spaces around commas
        .str.strip()
    )

    # Split on comma into list
    df[label_column] = df[label_column].str.split(',')

    # Explode into multiple rows
    df = df.explode(label_column).reset_index(drop=True)

    # Strip again (after explode) and drop empties
    df[label_column] = df[label_column].astype(str).str.strip()
    df = df[df[label_column] != ""]

    return df

def preprocess_csv_traces(df, selected_features, label_column, sample=True, test_size=0.2, random_state=42):
    label_http_method = "http_method"
    label_http_status_msg = "http_status_msg"

    df = df.copy()

    # sanity checks...
    missing_features = [feature for feature in selected_features if feature not in df.columns]
    if missing_features:
        raise ValueError(f"Missing features in the DataFrame: {missing_features}")
    if label_column not in df.columns:
        raise ValueError(f"Missing label column '{label_column}' in the DataFrame.")

    # 1) First-level cleaning
    df[label_column] = df[label_column].fillna("Incomplete").astype(str).str.strip()
    df = df[df[label_column] != "Not_Classified"]

    df[label_http_method] = df[label_http_method].fillna("None").astype(str)
    df[label_http_status_msg] = df[label_http_status_msg].fillna("None").astype(str)

    # 2) Explode multi-label rows
    df = explode_multilabel_rows(df, label_column)

    # 3) Clean again after explode (important!)
    df[label_column] = df[label_column].astype(str).str.strip()
    df = df[df[label_column] != "Not_Classified"]

    # (optional) Debug: check for any remaining comma-labels
    bad_labels = sorted({lab for lab in df[label_column].unique() if ',' in str(lab)})
    if bad_labels:
        print("DEBUG: labels still containing commas after explode:", bad_labels[:20])

    # 4) Balance BENIGN
    benign_df = df[df[label_column] == 'BENIGN']
    other_df = df[df[label_column] != 'BENIGN']
    if sample:
        benign_df = benign_df.sample(frac=0.15, random_state=random_state)

    df = pd.concat([benign_df, other_df], ignore_index=True)

    X = df[selected_features]
    y = df[label_column]

    return X, y

    
def preprocess_csv_traces_old(df, selected_features, label_column, sample=True, test_size=0.2, random_state=42):
    label_http_method = "http_method"
    label_http_status_msg = "http_status_msg"

    df = df.copy()  # avoid SettingWithCopy

    # Ensure all selected features and the label are present in the DataFrame
    missing_features = [feature for feature in selected_features if feature not in df.columns]
    if missing_features:
        raise ValueError(f"Missing features in the DataFrame: {missing_features}")
    if label_column not in df.columns:
        raise ValueError(f"Missing label column '{label_column}' in the DataFrame.")

    # Clean/normalize label columns
    df = df[df[label_column] != "Not_Classified"]#Not_Classified
    df[label_column] = df[label_column].fillna("Incomplete").astype(str).str.strip()
    df[label_http_method] = df[label_http_method].fillna("None").astype(str)
    df[label_http_status_msg] = df[label_http_status_msg].fillna("None").astype(str)

    # Expand multi-label rows (after normalization)
    df = explode_multilabel_rows(df, label_column)

    # Warn if any column has only NaNs
    for col in df.columns:
        if df[col].isna().all():
            print(f"WARNING: Column {col} has all NaNs!")

    # Balance BENIGN
    benign_df = df[df[label_column] == 'BENIGN']
    other_df = df[df[label_column] != 'BENIGN']
    if sample:
        benign_df = benign_df.sample(frac=0.15, random_state=random_state)

    df = pd.concat([benign_df, other_df], ignore_index=True)

    X = df[selected_features]
    y = df[label_column]

    # Debug: check if any label still has commas
    bad_labels = sorted({lab for lab in y.unique() if ',' in str(lab)})
    if bad_labels:
        print("DEBUG: labels still containing commas after explode:", bad_labels[:20])

    return X, y



def report(y_test, y_pred, test_accuracy_log_file, label_encoder=None):
    # Decode labels if they were encoded
    if label_encoder is not None:
        y_test = label_encoder.inverse_transform(y_test)
        y_pred = label_encoder.inverse_transform(y_pred)

    # Ensure all labels are strings
    y_test = list(map(str, y_test))
    y_pred = list(map(str, y_pred))

    # Get the full set of unique labels from both sets
    full_labels = sorted(list(set(y_test) | set(y_pred)))

    # Generate confusion matrix
    cm = confusion_matrix(y_test, y_pred, labels=full_labels)

    # Prepare report text
    result_text = ""
    result_text += "\nClassification Report:\n"
    result_text += classification_report(
        y_test,
        y_pred,
        labels=full_labels,
        target_names=[str(lbl) for lbl in full_labels],
        zero_division=0  # Avoid warnings on undefined precision
    )

    accuracy = np.trace(cm) / np.sum(cm)
    result_text += f"\nAccuracy: {accuracy:.4f}\n"

    result_text += "\nNumber of flows predicted for each label:\n"
    predicted_counts = pd.Series(y_pred).value_counts()
    for label, count in predicted_counts.items():
        result_text += f"Predicted as '{label}': {count} flows\n"

    # Save report to file
    with open(test_accuracy_log_file, 'w') as f:
        f.write(result_text)

LABEL_COL = "attack_type"   # 比如 "Label", "attack_type" 等

def safe_read_csv(path, label_col: str = LABEL_COL) -> pd.DataFrame:
    """
    尝试安全地读取一个 CSV：
    1. 先用 C 引擎 + utf-8（最快）
    2. 如果 utf-8 解码失败 -> python 引擎 + latin1 + 跳过坏行
    3. 如果解析（行格式）失败 -> python 引擎 + utf-8 + 跳过坏行
    4. 读完后如果有标签列，顺便做一次清洗和修正
    """
    df = None

    # 1) 尝试最快路径：C engine + utf-8
    try:
        df = pd.read_csv(path)
    except UnicodeDecodeError as e:
        print(f"[warn] C engine utf-8 failed on {path}: {e}, retry with python engine + latin1")
        try:
            # 2) 编码问题：python engine + latin1 + 跳过坏行
            df = pd.read_csv(
                path,
                engine="python",
                on_bad_lines="skip",
                encoding="latin1",
            )
        except Exception as e2:
            print(f"[error] python engine + latin1 still failed on {path}: {e2}, SKIP this file.")
            return pd.DataFrame()   # 返回空 df，避免主流程崩掉

    except pd.errors.ParserError as e:
        print(f"[warn] C engine parser failed on {path}: {e}, retry with python engine (utf-8)")
        try:
            # 3) 行格式问题：python engine + utf-8 + 跳过坏行
            df = pd.read_csv(
                path,
                engine="python",
                on_bad_lines="skip",
            )
        except Exception as e2:
            print(f"[error] python engine parser still failed on {path}: {e2}, SKIP this file.")
            return pd.DataFrame()

    # 如果上面三步都没给 df 赋值，说明有其它异常
    if df is None:
        print(f"[error] unknown error when reading {path}, return empty DataFrame")
        return pd.DataFrame()

    # 4) 如果有标签列，做一些清洗（可选但推荐）
    if label_col in df.columns:
        s = df[label_col].astype(str).str.strip()

        # 去掉奇怪的不可见字符 / 非字母数字下划线（防止编码残留）
        s_clean = s.str.replace(r"[^\w]+", "", regex=True)

        # 如果你确定 SSH_Br 实际上就是 SSH_BruteForce，可以在这里统一
        s_clean = s_clean.replace({"SSH_Br": "SSH_BruteForce"})

        df[label_col] = s_clean

    return df


def label_test_trainedml_csv_linebyline_withfeatures_multiplemodes_parallel(models, selectedFeatures_models, test_file, output_file, header_names, label_encoder_models):
    print("!!!!!!!!!!!!!!!!!!")
    # init_empty_file(filename_metrics)

    pkt_actual_counter = 0
    correct_predictions = 0
    total_predictions = 0
    label_http_method = "http_method"
    label_http_status_msg = "http_status_msg"
    numModels = len(models)

    with open(output_file, "w", newline='') as out_csv:
        writer = csv.writer(out_csv)

        for i, chunk in enumerate(csv_reader(test_file, chunk_size=CHUNK_SIZE)):
            if i == 0:
                header = chunk
                new_header = header + header_names  # e.g., ["predicted_label", "confidence_score"]
                label_name_index = header.index(label_name)
                label_http_method_index = header.index(label_http_method)
                label_http_status_msg_index = header.index(label_http_status_msg)

                writer.writerow(new_header)
                continue  # Skip header row
            print("i:",i)
            batch_rows = []
            model_features = [[] for _ in range(numModels)]
            valid_row_flags = [True] * len(chunk)  # Flag to skip invalid rows

            # Preprocess rows: fix missing, validate, and collect features
            for row_idx, row in enumerate(chunk):
                try:
                    pkt_dict = dict(zip(header, row))
                    if pkt_dict.get(label_name) == 'Not_Classified':
                        valid_row_flags[row_idx] = False
                        continue

                    # Fill missing fields
                    if pkt_dict.get(label_name, '') == '':
                        row[label_name_index] = "Incomplete"
                        pkt_dict[label_name] = "Incomplete"
                    if pkt_dict.get(label_http_method, '') == '':
                        row[label_http_method_index] = "None"
                        pkt_dict[label_http_method] = "None"
                    if pkt_dict.get(label_http_status_msg, '') == '':
                        row[label_http_status_msg_index] = "None"
                        pkt_dict[label_http_status_msg] = "None"

                    for modelid in range(numModels):
                        # selected_features = selectedFeatures_models[modelid]
                        features = [
                            float(pkt_dict[col]) if col in pkt_dict and pkt_dict[col] != '' else np.nan
                            for col in selectedFeatures_models[modelid]
                        ]
                        if any(np.isnan(features)):
                            valid_row_flags[row_idx] = False
                            break
                        model_features[modelid].append(features)
                except Exception as e:
                    valid_row_flags[row_idx] = False
                    continue

            # Batch prediction for each model
            model_preds = [[] for _ in range(numModels)]
            model_probas = [[] for _ in range(numModels)]

            for modelid in range(numModels):
                valid_features = model_features[modelid]
                if not valid_features:
                    continue
                try:
                    selected_features = selectedFeatures_models[modelid]
                    X_df = pd.DataFrame(valid_features, columns=selected_features)
                    preds = models[modelid].predict(X_df)
                    probas = models[modelid].predict_proba(X_df)
                    top_probs = probas.max(axis=1)
                    decoded_preds = label_encoder_models[modelid].inverse_transform(preds)

                    model_preds[modelid] = decoded_preds
                    model_probas[modelid] = top_probs
                    # preds = models[modelid].predict(valid_features)
                    # probas = models[modelid].predict_proba(valid_features)
                    # top_probs = probas.max(axis=1)
                    # decoded_preds = label_encoder_models[modelid].inverse_transform(preds)
                    # model_preds[modelid] = decoded_preds
                    # model_probas[modelid] = top_probs
                except Exception as e:
                    print(f"Model {modelid} failed batch prediction: {e}")
                    continue

            # Combine predictions with rows
            pred_counters = [0] * numModels
            for row_idx, row in enumerate(chunk):
                if not valid_row_flags[row_idx]:
                    continue

                extended_row = list(row)
                for modelid in range(numModels):
                    if pred_counters[modelid] < len(model_preds[modelid]):
                        extended_row.append(model_preds[modelid][pred_counters[modelid]])
                        extended_row.append(f"{model_probas[modelid][pred_counters[modelid]]:.4f}")
                        pred_counters[modelid] += 1
                    else:
                        extended_row += ["N/A", "0.0000"]
                batch_rows.append(extended_row)

            writer.writerows(batch_rows)


models = []
features_models = []
header_names_models = []
label_encoder_models = []

# 1. for Netbeacon packet model
label_encoder1 = LabelEncoder()

rf_model1 = RandomForestClassifier(n_estimators=1, max_depth=9, random_state=42)
# #Encode labels if they are categorical
with open("trained_models_imc2/label_encoder_netbeacon_pktmodel_top5features.pkl", "rb") as f:
    label_encoder1 = joblib.load(f)
rf_model1 = joblib.load("trained_models_imc2/netbeacon_pktmodel_top5features.pkl")

# Add a neutral attribute to every sub-estimator so later code doesn't crash
if hasattr(rf_model1, "estimators_"):           # RandomForest, ExtraTrees, etc.
    for est in rf_model1.estimators_:
        if not hasattr(est, "monotonic_cst"):
            setattr(est, "monotonic_cst", None)
            
header_names = ["netbeacon_pktmodel_label", "netbeacon_pktmodel_labelscore"]
feature_columns = ['syn', 'packet_len', 'ip_ttl', 'layer4_header_length', 'window_size']
features_models.append(feature_columns)
models.append(rf_model1)
header_names_models.append(header_names)
label_encoder_models.append(label_encoder1)

# 2. for Netbeacon flow model
rf_model2 = RandomForestClassifier(n_estimators=1, max_depth=9, random_state=42)
# #Encode labels if they are categorical
with open("trained_models_imc2/label_encoder_netbeacon_flowmodel_top7features.pkl", "rb") as f:
    label_encoder2 = joblib.load(f)
rf_model2 = joblib.load("trained_models_imc2/netbeacon_flowmodel_top7features.pkl")

# Add a neutral attribute to every sub-estimator so later code doesn't crash
if hasattr(rf_model2, "estimators_"):           # RandomForest, ExtraTrees, etc.
    for est in rf_model2.estimators_:
        if not hasattr(est, "monotonic_cst"):
            setattr(est, "monotonic_cst", None)
            
header_names = ["netbeacon_flowmodel_label", "netbeacon_flowmodel_labelscore"]
feature_columns = ['pkt_len_max', 'window_size', 'pkt_len_avg', 'fwd_pkt_len_max', 'ip_ttl', 'bwd_pkt_len_max', 'pkt_len_std']
features_models.append(feature_columns)
models.append(rf_model2)
header_names_models.append(header_names)
label_encoder_models.append(label_encoder2)

# 3. for immunity flow model
rf_model3 = RandomForestClassifier(n_estimators=100, max_depth=9, random_state=42)
# #Encode labels if they are categorical
with open("trained_models_imc2/label_encoder_immunity_flowmodel_37features_rf3.pkl", "rb") as f:
    label_encoder3 = joblib.load(f)
rf_model3 = joblib.load("trained_models_imc2/immunity_flowmodel_37features_rf3.pkl")

# Add a neutral attribute to every sub-estimator so later code doesn't crash
if hasattr(rf_model3, "estimators_"):           # RandomForest, ExtraTrees, etc.
    for est in rf_model3.estimators_:
        if not hasattr(est, "monotonic_cst"):
            setattr(est, "monotonic_cst", None)
            
header_names = ["immunity_flowmodel_label", "immunity_flowmodel_labelscore"]
feature_columns = ['window_size', 'pkt_len_max', 'ip_ttl', 'pkt_len_avg', 'fwd_pkt_len_max', 
    'bwd_pkt_len_max', 'ack_cnt', 'fl_byt_s', 'fwd_hdr_len', 'fwd_pkt_s', 
    'bwd_pkt_s', 'fl_pkt_s', 'bwd_hdr_len', 'fl_dur', 'tot_packets', 
    'syn', 'pkt_len_std', 'tot_fwd', 'fwd_iat_max', 'fwd_iat_avg', 
    'bwd_iat_max', 'fwd_pkt_len_avg', 'fwd_iat_tot', 'bwd_iat_avg', 'bwd_pkt_len_avg', 
    'bwd_iat_tot', 'tot_bwd', 'fwd_pkt_len_std', 'bwd_pkt_len_std', 'psh_cnt', 
    'fwd_iat_std', 'packet_len', 'syn_cnt', 'bwd_iat_std', 'fw_psh_flags', 'bw_psh_flags', 'fwd_pkt_len_min'
    ]
features_models.append(feature_columns)
models.append(rf_model3)
header_names_models.append(header_names)
label_encoder_models.append(label_encoder3)

# input_directory = "/users/weicuidi/finaltraces_mawi1216/home/stu024/CIC/processed_pcap/cpp_MAWI/finalized_labeled_trace/1216_only_tcp/chunk_latest_chunks_only_2025/"
input_directory = "attack_traces/"
pattern = "*.csv"
output_dir = "finaltraces_attacks/"
# matched_files = glob.glob(os.path.join(input_directory, pattern))
matched_files = sorted(glob.glob(os.path.join(input_directory, pattern)))
# print("\nmatched_files:",matched_files)
i = 0
for test_file in matched_files:
    base_filename = os.path.basename(test_file) # "file1.csv"
    name_without_ext = os.path.splitext(base_filename)[0] # "file1"
    output_file = output_dir + name_without_ext + "_v1.csv"
    print(f"test_file:{base_filename}, output_file:{output_file}")
    label_test_trainedml_csv_linebyline_withfeatures_multiplemodes_parallel(models, features_models, test_file, output_file, header_names_models, label_encoder_models)
    
sys.exit()

# # below is the training code

# # Suppose your CSV file is named 'traces.csv'
# csv_files = []
# csv_files.append("mawi1216_imc/chunk_16.csv")
# csv_files.append("mawi1216_imc/chunk_17.csv")
# csv_files.append("mawi1216_imc/chunk_18.csv")
# csv_files.append("mawi1216_imc/chunk_19.csv")
# csv_files.append("mawi1216_imc/chunk_20.csv")
# csv_files.append("mawi1216_imc/chunk_21.csv")
# # csv_files.append("mawi1216_imc/chunk_6.csv")
# # csv_files.append("mawi1216_imc/chunk_7.csv")
# # csv_files.append("mawi1216_imc/chunk_8.csv")
# csv_files.append("attack_traces/ftp_bruteforce_1_pcap_latest.csv")
# csv_files.append("attack_traces/ftp_bruteforce_2_pcap_latest.csv")
# csv_files.append("attack_traces/ftp_bruteforce_3_pcap_latest.csv")
# csv_files.append("attack_traces/slowloris-1_pcap_latest.csv")
# csv_files.append("attack_traces/slowloris-2_pcap_latest.csv")
# csv_files.append("attack_traces/slowloris-3_pcap_latest.csv")
# csv_files.append("attack_traces/ssh-bruteforce-1_pcap_latest.csv")
# csv_files.append("attack_traces/ssh-bruteforce-2_pcap_latest.csv")
# csv_files.append("attack_traces/ssh-bruteforce-3_pcap_latest.csv")

# test_csvfs = []
# # test_csvfs.append("mawi1216_imc/chunk_20.csv")
# # test_csvfs.append("mawi1216_imc/chunk_21.csv")
# test_csvfs.append("mawi1216_imc/chunk_22.csv")
# test_csvfs.append("attack_traces/ftp_bruteforce_8_pcap_latest.csv")
# test_csvfs.append("attack_traces/ftp_bruteforce_9_pcap_latest.csv")
# test_csvfs.append("attack_traces/ftp_bruteforce_10_pcap_latest.csv")
# test_csvfs.append("attack_traces/slowloris-8_pcap_latest.csv")
# test_csvfs.append("attack_traces/slowloris-9_pcap_latest.csv")
# test_csvfs.append("attack_traces/slowloris-10_pcap_latest.csv")
# test_csvfs.append("attack_traces/ssh-bruteforce-8_pcap_latest.csv")
# test_csvfs.append("attack_traces/ssh-bruteforce-9_pcap_latest.csv")
# test_csvfs.append("attack_traces/ssh-bruteforce-10_pcap_latest.csv")
# # Read the CSV file
# # df = pd.read_csv(csv_file, low_memory=False)
# dfs = []
# for file in csv_files:
#     print("Loading:", file)
#     df = pd.read_csv(file, low_memory=False)
#     dfs.append(df)
# df_train = pd.concat(dfs, ignore_index=True)

# dfs_test = []
# for file in test_csvfs:
#     print("Loading:", file)
#     df = pd.read_csv(file, low_memory=False)
#     dfs_test.append(df)
# df_test = pd.concat(dfs_test, ignore_index=True)

# # dfs_test = []
# # for file in test_csvfs:
# #     print("Loading:", file)
# #     dfs_test.append(pd.read_csv(file, low_memory=False))
# # df_test = pd.concat(dfs_test, ignore_index=True)

# all_features = ['window_size', 'pkt_len_max', 'ip_ttl', 'pkt_len_avg', 'fwd_pkt_len_max', 
#     'bwd_pkt_len_max', 'ack_cnt', 'fl_byt_s', 'fwd_hdr_len', 'fwd_pkt_s', 
#     'bwd_pkt_s', 'fl_pkt_s', 'bwd_hdr_len', 'fl_dur', 'tot_packets', 
#     'syn', 'pkt_len_std', 'tot_fwd', 'fwd_iat_max', 'fwd_iat_avg', 
#     'bwd_iat_max', 'fwd_pkt_len_avg', 'fwd_iat_tot', 'bwd_iat_avg', 'bwd_pkt_len_avg', 
#     'bwd_iat_tot', 'tot_bwd', 'fwd_pkt_len_std', 'bwd_pkt_len_std', 'psh_cnt', 
#     'fwd_iat_std', 'packet_len', 'syn_cnt', 'bwd_iat_std', 'fw_psh_flags', 'bw_psh_flags', 'fwd_pkt_len_min', 'layer4_header_length'
#     ]
# X_train, y_train = preprocess_csv_traces(df_train, all_features, label_name, sample=True, test_size=0.2, random_state=42)
# X_test, y_test = preprocess_csv_traces(df_test, all_features, label_name, sample=True, test_size=0.2, random_state=42)

# # For Netbeacon packet model
# # Define your selected features and label column
# feature_columns = ['syn', 'packet_len', 'ip_ttl', 'layer4_header_length', 'window_size']
# #Encode labels to integers for XGBoost
# le = LabelEncoder()
# y_train_enc = le.fit_transform(y_train)
# y_test_enc  = le.transform(y_test)
# rf_model1 = RandomForestClassifier(n_estimators=1, max_depth=9, random_state=42)
# rf_model1.fit(X_train[feature_columns], y_train_enc)
# joblib.dump(rf_model1, "trained_models_imc2/netbeacon_pktmodel_top5features.pkl")
# y_pred_rf1 = rf_model1.predict(X_test[feature_columns])
# joblib.dump(le, "trained_models_imc2/label_encoder_netbeacon_pktmodel_top5features.pkl")
# report(y_test_enc, y_pred_rf1, "trained_models_imc2/netbeacon_pktmodel_top5features.log", label_encoder=le)
# del rf_model1
# gc.collect()
# print("+++++++++++++++Finished 1st model+++++++++++++++")
# # sys.exit(0)

# # For Netbeacon flow model
# feature_columns = ['pkt_len_max', 'window_size', 'pkt_len_avg', 'fwd_pkt_len_max', 'ip_ttl', 'bwd_pkt_len_max', 'pkt_len_std']
# # X_train, y_train = preprocess_csv_traces(df, feature_columns, label_name, sample=True, test_size=0.2, random_state=42)
# #Encode labels to integers for XGBoost
# le = LabelEncoder()
# y_train_enc = le.fit_transform(y_train)
# y_test_enc  = le.transform(y_test)
# rf_model2 = RandomForestClassifier(n_estimators=1, max_depth=9, random_state=42)
# rf_model2.fit(X_train[feature_columns], y_train_enc)
# joblib.dump(rf_model2, "trained_models_imc2/netbeacon_flowmodel_top7features.pkl")
# y_pred_rf2 = rf_model2.predict(X_test[feature_columns])
# joblib.dump(le, "trained_models_imc2/label_encoder_netbeacon_flowmodel_top7features.pkl")
# report(y_test_enc, y_pred_rf2, "trained_models_imc2/netbeacon_flowmodel_top7features.log", label_encoder=le)
# del rf_model2
# gc.collect()
# print("+++++++++++++++Finished 2nd model+++++++++++++++")

# # For immunity flow model
# feature_columns = ['window_size', 'pkt_len_max', 'ip_ttl', 'pkt_len_avg', 'fwd_pkt_len_max', 
#     'bwd_pkt_len_max', 'ack_cnt', 'fl_byt_s', 'fwd_hdr_len', 'fwd_pkt_s', 
#     'bwd_pkt_s', 'fl_pkt_s', 'bwd_hdr_len', 'fl_dur', 'tot_packets', 
#     'syn', 'pkt_len_std', 'tot_fwd', 'fwd_iat_max', 'fwd_iat_avg', 
#     'bwd_iat_max', 'fwd_pkt_len_avg', 'fwd_iat_tot', 'bwd_iat_avg', 'bwd_pkt_len_avg', 
#     'bwd_iat_tot', 'tot_bwd', 'fwd_pkt_len_std', 'bwd_pkt_len_std', 'psh_cnt', 
#     'fwd_iat_std', 'packet_len', 'syn_cnt', 'bwd_iat_std', 'fw_psh_flags', 'bw_psh_flags', 'fwd_pkt_len_min'
#     ]
# # X_train, y_train = preprocess_csv_traces(df, feature_columns, label_name, sample=True, test_size=0.2, random_state=42)
# # print("\n=== UNIQUE LABELS IN y_train ===")
# # for v in sorted(set(y_train)):
# #     print("train label:", repr(v))

# # print("\n=== UNIQUE LABELS IN y_test ===")
# # for v in sorted(set(y_test)):
# #     print("test label:", repr(v))

# # # 查找 test 中有但 train 中没有的 label
# # unknown = set(y_test) - set(y_train)
# # print("\n=== LABELS ONLY IN TEST (NOT IN TRAIN) ===")
# # for v in unknown:
# #     print("unknown:", repr(v))
# le = LabelEncoder()
# y_train_enc = le.fit_transform(y_train)
# y_test_enc  = le.transform(y_test)
# rf_model3 = RandomForestClassifier(n_estimators=100, max_depth=9, random_state=42)
# rf_model3.fit(X_train[feature_columns], y_train_enc)
# # y_pred_rf2 = rf_model3.predict(X_test)
# # report(y_test_enc, y_pred_rf2, logfile, label_encoder=label_encoder)
# joblib.dump(rf_model3, "trained_models_imc2/immunity_flowmodel_37features_rf3.pkl")
# y_pred_rf3 = rf_model3.predict(X_test[feature_columns])
# joblib.dump(le, "trained_models_imc2/label_encoder_immunity_flowmodel_37features_rf3.pkl")
# report(y_test_enc, y_pred_rf3, "trained_models_imc2/immunity_flowmodel_37features_rf3.log", label_encoder=le)
# del rf_model3
# gc.collect()
# print("+++++++++++++++Finished 3rd model+++++++++++++++")