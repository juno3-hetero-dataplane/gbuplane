#!/usr/bin/env python
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, classification_report
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import precision_recall_fscore_support, classification_report
import joblib
import sys
import os
import csv


T2 = 0.8   

class randomforest_ML:
    def __init__(self):        
        self.selected_features = [
            'packet_len','ip_ttl','ip_id','ip_header_length','layer4_header_length',
            'payload_length','tcp_flags','syn','syn_ack','ack_flag','fin','rst','push',
            'urg','cwr','ece','window_size','tot_packets','tot_fwd','tot_bwd',
            'fwd_pkt_len_min','fwd_pkt_len_max','fwd_pkt_len_avg','fwd_pkt_len_std',
            'bwd_pkt_len_min','bwd_pkt_len_max','bwd_pkt_len_avg','bwd_pkt_len_std'
        ]
        # Selected features (same as those used during training)
        """selected_features = [
            'packet_len', 'ip_ttl', 'ip_id', 'ip_header_length', 'layer4_header_length',
            'payload_length', 'tcp_flags', 'syn', 'syn_ack', 'ack_flag', 'fin', 'rst', 
            'push', 'urg', 'cwr', 'ece', 'window_size', 'tot_fwd', 'tot_bwd',
            'fwd_pkt_len_min', 'fwd_pkt_len_max', 'fwd_pkt_len_avg', 'fwd_pkt_len_std',
            'bwd_pkt_len_min', 'bwd_pkt_len_max', 'bwd_pkt_len_avg', 'bwd_pkt_len_std',
            'fl_dur', 'fl_iat_tot', 'fl_iat_min', 'fl_iat_max', 'fl_iat_avg', 'fl_iat_std',
            'fl_byt_s', 'fl_pkt_s', 'fwd_hdr_len', 'bwd_hdr_len', 'fwd_pkt_s', 'bwd_pkt_s'
        ]"""
        
        #Metrics for test_trainedml_csv_linebyline()
        #self.snic_monitored_pkts = 0
        #self.snic_reappear_safe_flows_pkts = 0
        self.safescore_threshold = T2
        self.stealthscan_ml_noscore = 0
        self.synflood_ml_noscore = 0
        self.otherlabels_ml_noscore = 0
        self.total_benign_ml_withscore = 0
        self.total_benign_ml_noscore = 0  # total benign classified by ML. Precision = benign_correct/total_benign
        self.benign_correct_score = 0  #given a flows with ground truth "UNKNOWN", if the ML outputs "UNKNOWN", we count it
        self.benign_correct_noscore = 0  #given a flows with ground truth "UNKNOWN", if the ML outputs "UNKNOWN", we count it
        self.total_benign_groundtruth = 0  #total benign classified by GroundTruth. recall = benign_correct/total_benign_groundtruth
        self.benign_wrong = 0 #given a flows with ground truth "UNKNOWN", if the ML outputs others instead of "UNKNOWN", we count it
        
        
    def train_model_save_pkl(self, train_file, output_ml_file):
        # Load the dataset
        df_train = pd.read_csv(train_file)

        # Handle missing values and infinities
        df_train.replace([np.inf, -np.inf], np.nan, inplace=True)
        df_train.dropna(inplace=True)
        
        # Step 1: Identify duplicate column names (excluding the first occurrence)
        duplicate_columns = df_train.columns.duplicated(keep='first')
        # Step 2: Remove the duplicate columns
        df = df_train.loc[:, ~duplicate_columns]
        # Step 3: Remove columns with ".1" suffix
        df = df.loc[:, ~df.columns.str.endswith('.1')]

        ## Training with only selected features
        X_train = df_train[self.selected_features]
        y_train = df_train['label']
        
        # Create a pipeline with StandardScaler and RandomForestClassifier
        rf = make_pipeline(
            StandardScaler(),
            RandomForestClassifier(max_depth=13, random_state=42, n_estimators=100)
        )
        # Train the model
        rf.fit(X_train, y_train)
        # Save the trained model to a file
        joblib.dump(rf, output_ml_file)
        print("Model saved as ", output_ml_file)
        
    def train_model_save_pkl_without_feature_name(self, train_file, output_ml_file):
        # Load the dataset
        df_train = pd.read_csv(train_file)

        # Handle missing values and infinities
        df_train.replace([np.inf, -np.inf], np.nan, inplace=True)
        df_train.dropna(inplace=True)
        
        # Step 1: Identify duplicate column names (excluding the first occurrence)
        duplicate_columns = df_train.columns.duplicated(keep='first')
        # Step 2: Remove the duplicate columns
        df = df_train.loc[:, ~duplicate_columns]
        # Step 3: Remove columns with ".1" suffix
        df = df.loc[:, ~df.columns.str.endswith('.1')]

        ## Training with only selected features
        X_train = df_train[self.selected_features].values  # Convert to NumPy array
        y_train = df_train['label'].values  # Convert to NumPy array
        
        # Create a pipeline with StandardScaler and RandomForestClassifier
        rf = make_pipeline(
            StandardScaler(),
            RandomForestClassifier(max_depth=13, random_state=42, n_estimators=100)
        )
        # Train the model
        rf.fit(X_train, y_train)
        # Save the trained model to a file
        joblib.dump(rf, output_ml_file)
        print("Model saved as ", output_ml_file)
        
    def load_trainedml_pkl(self, model_path):
        if not os.path.exists(model_path):
            print(f"Error: The model file '{model_path}' does not exist.")
            sys.exit()
        self.model = joblib.load(model_path)
        print(f"Model loaded from '{model_path}'")
    def test_trainedml_csv(self, test_file):
        # Load the dataset
        #df_test = pd.read_csv()
        df_test = pd.read_csv(test_file)
        # Prepare test data
        X_test = df_test[self.selected_features]
        print("11111:",len(X_test))
        y_test = df_test['label']
        
        # Ensure test data has no missing values
        if X_test.isnull().values.any():
            print("Test data contains NaN values. Please handle them before testing.")
            sys.exit()
        print(len(X_test))
        # Predict on the test set
        y_pred = self.model.predict(X_test)
        # Get the full set of unique labels from the test data
        full_labels = sorted(list(set(y_test) | set(y_pred)))

        # Generate confusion matrix
        cm = confusion_matrix(y_test, y_pred, labels=full_labels)

        # Generate classification report
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, labels=full_labels, target_names=[str(lbl) for lbl in full_labels]))

        # Calculate metrics
        accuracy = np.trace(cm) / np.sum(cm)
        print(f"Accuracy: {accuracy:.4f}")
        
        print("\nNumber of flows predicted for each label:")
        predicted_counts = pd.Series(y_pred).value_counts()
        for label, count in predicted_counts.items():
            print(f"Predicted as '{label}': {count} flows")
        
    def test_trainedml_csv_Xtest_v2(self, test_file):
        # Load the dataset
        df_test = pd.read_csv(test_file)
        
        # Prepare test data
        X_test = df_test[self.selected_features].values  # Convert to NumPy array
        y_test = df_test['label'].values  # Convert to NumPy array
        print("11111:", len(X_test))
        
        # Ensure test data has no missing values
        if np.isnan(X_test).any():
            print("Test data contains NaN values. Please handle them before testing.")
            sys.exit()
        print(len(X_test))
        
        # Predict on the test set one by one
        y_pred = []
        for row in X_test:
            # Reshape the row to be a 2D array (1 sample, n_features) for the model
            #print(row.reshape(1, -1))
            #return
            prediction = self.model.predict(row.reshape(1, -1))[0]
            y_pred.append(prediction)
            
        
        # Get the full set of unique labels from the test data
        full_labels = sorted(list(set(y_test) | set(y_pred)))

        # Generate confusion matrix
        cm = confusion_matrix(y_test, y_pred, labels=full_labels)

        # Generate classification report
        print("\nClassification Report:")
        print(classification_report(y_test, y_pred, labels=full_labels, target_names=[str(lbl) for lbl in full_labels]))

        # Calculate metrics
        accuracy = np.trace(cm) / np.sum(cm)
        print(f"Accuracy: {accuracy:.4f}")
        
        # Count and print flows for each label in predictions
        print("\nNumber of flows predicted for each label:")
        predicted_counts = pd.Series(y_pred).value_counts()
        for label, count in predicted_counts.items():
            print(f"Predicted as '{label}': {count} flows")


    def get_apkt_flow_classification(self, pkt_formated):
        #print(key_str)
        #print(pkt_formated[:27])
        #tuples: 5 tuples: 
        # pkt_formated: [pkt fwd counter(0), pkt bwd counter(1), pkt fwd flags(2), pkt bwd flags(3),pkt fwd size/length(4), pkt bwd size/length(5),
        #  prevtimestamp_fwd(6), suminterarrival_fwd(7), mininterarrival_fwd(8), maxinterarrival_fwd(9), 
        #  prevtimestamp_bwd(10), suminterarrival_bwd(11), mininterarrival_bwd(12), maxinterarrival_bwd(13)]

        # Example input data (replace with your actual data)
        # Flow IAT Max, Packet Length Mean, Label
        # 4951173,3525,DoS slowloris
        # input_data = [[feature1, feature2, feature3, ..., featureN]]
        #input_data = [[4951173,3525]]
        
        
        """#input_data = [[float(pkt_formated[7])/pkt_formated[0], float(pkt_formated[4])/pkt_formated[0]]]
        # Convert input_data to a DataFrame with feature names
        input_data = pd.DataFrame([pkt_formated[:27]], columns=self.selected_features)
        # Reshape input_data to (1, n_features) if it's a single sample
        # Get the probability estimates for each class
        confidence_scores = self.model.predict_proba(input_data)
        # For binary classification, confidence_scores will look like: [[0.3, 0.7]]
        # where 0.3 is the probability for class 0 and 0.7 is the probability for class 1

        #print("Confidence scores for each class:", confidence_scores)

        # Predicted class based on the highest confidence score
        predicted_class = self.model.predict(input_data)
        # Find the index of the highest confidence score
        highest_confidence_index = confidence_scores[0].argmax()
        highest_confidence_score = confidence_scores[0][highest_confidence_index]"""
        # Get the prediction score for each class
        #input_data = list(map(int, pkt_formated[:28]))
        input_data = pkt_formated[:28]
        confidence_scores = self.model.predict_proba([input_data])
        #print([input_data])
        highest_confidence_index = confidence_scores[0].argmax()
        highest_confidence_score = confidence_scores[0][highest_confidence_index]
        # Get the predicted label  
        predicted_class = self.model.predict(np.array(pkt_formated[:28]).reshape(1, -1))[0]

        """if(predicted_class == 'BENIGN' and highest_confidence_index >= self.safescore_threshold):
            return predicted_class
        elif(highest_confidence_index >= self.safescore_threshold):
            return predicted_class"""
        return predicted_class, highest_confidence_score

    def test_trainedml_csv_linebyline_confusion(self, test_file, error_log_file, filename_metrics):
        # Initialize counters
        init_empty_file(error_log_file)    
        init_empty_file(filename_metrics)    
        pkt_counter = 0
        pkt_actual_counter = 0

        # Lists to collect ground truth and predictions
        ground_truth_labels = []
        predicted_labels = []

        # Process each row in the CSV file
        for row in csv_reader(test_file):
            if(pkt_actual_counter > 0 and pkt_actual_counter % 1000 == 0):
                print_dict(pkt_counter, pkt_actual_counter)
            pkt_counter += 1
            if len(row) == 0 or not row[3].isdigit():
                continue
            pkt_actual_counter += 1

            pkt_formated = row[7:]
            ground_truth_label = pkt_formated[-1]  # Ground truth label (last column)
            flow_type, flowtype_score = self.get_apkt_flow_classification(pkt_formated[:-1])  # Prediction

            # Append to lists
            ground_truth_labels.append(ground_truth_label)
            predicted_labels.append(flow_type if flow_type else "UNKNOWN")  # Default to "UNKNOWN" if None

            # Update counters based on conditions
            if ground_truth_label == "UNKNOWN":
                self.total_benign_groundtruth += 1
                if flow_type == "UNKNOWN":
                    if flowtype_score >= self.safescore_threshold:
                        self.benign_correct_score += 1
                    self.benign_correct_noscore += 1
                else:
                    self.benign_wrong += 1

            if flow_type == "UNKNOWN":
                if flowtype_score >= self.safescore_threshold:
                    self.total_benign_ml_withscore += 1
                self.total_benign_ml_noscore += 1
            if pkt_actual_counter >= 10:
                break

        # Generate confusion matrix and classification report
        labels = sorted(set(ground_truth_labels + predicted_labels))  # Unique labels
        cm = confusion_matrix(ground_truth_labels, predicted_labels, labels=labels)
        report = classification_report(ground_truth_labels, predicted_labels, labels=labels, target_names=labels)

        # Print results
        print("\nConfusion Matrix:")
        print(pd.DataFrame(cm, index=labels, columns=labels))
        print("\nClassification Report:")
        print(report)

        # Accuracy
        accuracy = sum(cm.diagonal()) / cm.sum()
        print(f"Accuracy: {accuracy:.4f}")
        
    def test_trainedml_csv_linebyline(self, test_file, error_log_file, filename_metrics):
        init_empty_file(error_log_file)    
        init_empty_file(filename_metrics)    
        pkt_counter = 0
        pkt_actual_counter = 0
        for row in csv_reader(test_file):
            if(pkt_actual_counter > 0 and pkt_actual_counter%1000 == 0):
                print_dict(pkt_counter, pkt_actual_counter)
            #print("\n")
            #print(row)
            pkt_counter += 1
            if (len(row) == 0 or not row[3].isdigit()):
                continue
            pkt_actual_counter += 1
            pkt_formated = row[7:]
            pkthdr_tuples = row[0].split('-')
            pkthdr_str = ','.join(pkthdr_tuples)
            flow_type,flowtype_score = self.get_apkt_flow_classification(pkt_formated[:-1])    #res_str
            #print("classified:",flow_type,flowtype_score)
            #if pkt_actual_counter >= 11:
                #print("pkt_actual_counter:",pkt_actual_counter)
            #    break
            if pkt_formated[-1] == "UNKNOWN":  #res_values is groundtruth
                self.total_benign_groundtruth += 1
                if flow_type == "UNKNOWN":
                    if flowtype_score >= self.safescore_threshold:
                        #self.total_benign_ml += 1
                        self.benign_correct_score += 1   #Precision=benign_correct/total_benign_ml_withthreshold, recall=benign_correct/total_benign_groundtruth
                        #return flow_type, res_str
                    self.benign_correct_noscore += 1
                else:
                    self.benign_wrong += 1   
                    #with open(error_log_file, "a+") as f:
                    #    f.write(f"{res_str},{res_values[-1]},{flow_type},{flowtype_score}\n")  
            if flow_type != None:
                if flow_type == "UNKNOWN":
                    if flowtype_score >= self.safescore_threshold:
                        self.total_benign_ml_withscore += 1
                    self.total_benign_ml_noscore += 1
                    with open(error_log_file, "a+") as f:
                        f.write(f"{pkthdr_str},{pkt_formated[-1]},{flow_type},{flowtype_score},{pkt_formated}\n")  
                    
                elif flow_type == "STEALTHSCAN":
                    self.stealthscan_ml_noscore += 1
                elif flow_type == "SYNFLOOD":
                    self.synflood_ml_noscore += 1
                else:
                    self.otherlabels_ml_noscore += 1
            
        if(pkt_actual_counter > 0 and pkt_actual_counter%1000 != 0):
                print_dict(pkt_counter, pkt_actual_counter)
        #return 
                
def csv_reader(filename):
    #A generator function to read a CSV file line by line.
    with open(filename, newline='') as csvfile:
        reader = csv.reader(csvfile)
        for row in reader:
            #print("row:",row)
            yield row
def print_dict(readed_flowsnum, readed_actualflowsnum):
    with open(filename_metrics, "a+") as file:
            file.write(f"{readed_flowsnum},{readed_actualflowsnum},{rf_ml.benign_correct_score},{rf_ml.total_benign_ml_withscore},,"
            f"{rf_ml.benign_correct_noscore},{rf_ml.total_benign_ml_noscore},{rf_ml.total_benign_groundtruth},,"
            f"{rf_ml.stealthscan_ml_noscore},{rf_ml.synflood_ml_noscore},{rf_ml.otherlabels_ml_noscore}\n")
def init_empty_file(filename):
    with open(filename, "w") as file:
        file.write("")
# Handle missing values and infinities in the test dataset
#df_test.replace([np.inf, -np.inf], np.nan, inplace=True)
#df_test.dropna(inplace=True)
rf_ml = randomforest_ML()
#train and save the trained model to pkl
trained_file = os.path.expanduser('./output_file_1_new.csv')
save_model_file = os.path.expanduser('./flow_level_mawi.pkl')
#rf_ml.train_model_save_pkl(trained_file, save_model_file)
#rf_ml.train_model_save_pkl_without_feature_name(trained_file, save_model_file)
#sys.exit()

# Load the pre-trained model from the .pkl file
model_path = os.path.expanduser('./flow_level_mawi.pkl')
rf_ml.load_trainedml_pkl(model_path)

test_file = os.path.expanduser('./output_file_2_new.csv')  #output_file_2_new
#rf_ml.test_trainedml_csv(test_file)
#rf_ml.test_trainedml_csv_Xtest_v2(test_file)

error_log_file = os.path.expanduser("~/simulator_res/load_test_rf_cuidi_log_tmp.csv")
filename_metrics = os.path.expanduser("~/simulator_res/load_test_rf_cuidi_metrics_tmp.csv")
rf_ml.test_trainedml_csv_linebyline(test_file, error_log_file, filename_metrics)

#error_log_file = os.path.expanduser("~/simulator_res/load_test_rf_cuidi_log_confusion.csv")
#filename_metrics = os.path.expanduser("~/simulator_res/load_test_rf_cuidi_metrics_confusion.csv")
#rf_ml.test_trainedml_csv_linebyline_confusion(test_file, error_log_file, filename_metrics)







