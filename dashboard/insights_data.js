window.XNIDS_INSIGHTS = {
 "generated": "2026-12-07 16:41",
 "experiments": {
  "binary_benign_vs_ddos": {
   "n_test": 151039,
   "accuracy": 0.99996,
   "macro_f1": 0.99993,
   "weighted_f1": 0.99996,
   "macro_recall": 0.99993,
   "per_class_f1": {
    "0": 1.0,
    "1": 0.9999
   }
  },
  "multiclass_v1_baseline": {
   "n_test": 565562,
   "accuracy": 0.99864,
   "macro_f1": 0.91087,
   "weighted_f1": 0.99862,
   "macro_recall": 0.90499,
   "per_class_f1": {
    "BENIGN": 0.9993,
    "Bot": 0.8271,
    "DDoS": 0.9998,
    "DoS GoldenEye": 0.9951,
    "DoS Hulk": 0.9985,
    "DoS Slowhttptest": 0.9914,
    "DoS slowloris": 0.9978,
    "FTP-Patator": 0.9991,
    "PortScan": 0.9948,
    "SSH-Patator": 0.9996,
    "Web Attack - Brute Force": 0.7604,
    "Web Attack - XSS": 0.3675
   }
  },
  "multiclass_v2_grouped_web": {
   "n_test": 499566,
   "accuracy": 0.9985,
   "macro_f1": 0.97881,
   "weighted_f1": 0.99849,
   "macro_recall": 0.97288,
   "per_class_f1": {
    "BENIGN": 0.9991,
    "Bot": 0.8347,
    "DDoS": 0.9998,
    "DoS GoldenEye": 0.9951,
    "DoS Hulk": 0.9978,
    "DoS Slowhttptest": 0.9881,
    "DoS slowloris": 0.993,
    "FTP-Patator": 1.0,
    "PortScan": 0.9885,
    "SSH-Patator": 0.9969,
    "Web Attack": 0.9739
   }
  },
  "capped_rf_plain": {
   "n_test": 145136,
   "accuracy": 0.99842,
   "macro_f1": 0.98937,
   "weighted_f1": 0.99841,
   "macro_recall": 0.98674,
   "per_class_f1": {
    "BENIGN": 0.9984,
    "Bot": 0.9314,
    "DDoS": 0.9998,
    "DoS GoldenEye": 0.9956,
    "DoS Hulk": 0.999,
    "DoS Slowhttptest": 0.9933,
    "DoS slowloris": 0.9953,
    "FTP-Patator": 1.0,
    "PortScan": 0.9981,
    "SSH-Patator": 0.9969,
    "Web Attack": 0.9751
   }
  },
  "capped_rf_class_weight": {
   "n_test": 145136,
   "accuracy": 0.99848,
   "macro_f1": 0.98946,
   "weighted_f1": 0.99848,
   "macro_recall": 0.98703,
   "per_class_f1": {
    "BENIGN": 0.9985,
    "Bot": 0.9314,
    "DDoS": 0.9999,
    "DoS GoldenEye": 0.9959,
    "DoS Hulk": 0.9991,
    "DoS Slowhttptest": 0.9933,
    "DoS slowloris": 0.9944,
    "FTP-Patator": 1.0,
    "PortScan": 0.9981,
    "SSH-Patator": 0.9984,
    "Web Attack": 0.9751
   }
  },
  "capped_rf_smote": {
   "n_test": 145136,
   "accuracy": 0.99852,
   "macro_f1": 0.99003,
   "weighted_f1": 0.99852,
   "macro_recall": 0.98858,
   "per_class_f1": {
    "BENIGN": 0.9985,
    "Bot": 0.9344,
    "DDoS": 0.9998,
    "DoS GoldenEye": 0.9956,
    "DoS Hulk": 0.9991,
    "DoS Slowhttptest": 0.9938,
    "DoS slowloris": 0.9949,
    "FTP-Patator": 1.0,
    "PortScan": 0.9981,
    "SSH-Patator": 0.9984,
    "Web Attack": 0.9776
   }
  },
  "capped_decision_tree": {
   "n_test": 145136,
   "accuracy": 0.99824,
   "macro_f1": 0.98799,
   "weighted_f1": 0.99824,
   "macro_recall": 0.98666,
   "per_class_f1": {
    "BENIGN": 0.9983,
    "Bot": 0.9253,
    "DDoS": 0.9999,
    "DoS GoldenEye": 0.9954,
    "DoS Hulk": 0.9992,
    "DoS Slowhttptest": 0.9909,
    "DoS slowloris": 0.9921,
    "FTP-Patator": 0.9987,
    "PortScan": 0.9973,
    "SSH-Patator": 0.9992,
    "Web Attack": 0.9716
   }
  },
  "capped_random_forest": {
   "n_test": 145136,
   "accuracy": 0.99842,
   "macro_f1": 0.98937,
   "weighted_f1": 0.99841,
   "macro_recall": 0.98674,
   "per_class_f1": {
    "BENIGN": 0.9984,
    "Bot": 0.9314,
    "DDoS": 0.9998,
    "DoS GoldenEye": 0.9956,
    "DoS Hulk": 0.999,
    "DoS Slowhttptest": 0.9933,
    "DoS slowloris": 0.9953,
    "FTP-Patator": 1.0,
    "PortScan": 0.9981,
    "SSH-Patator": 0.9969,
    "Web Attack": 0.9751
   }
  },
  "capped_hist_gradient_boosting": {
   "n_test": 145136,
   "accuracy": 0.99694,
   "macro_f1": 0.97407,
   "weighted_f1": 0.99696,
   "macro_recall": 0.97904,
   "per_class_f1": {
    "BENIGN": 0.9971,
    "Bot": 0.8795,
    "DDoS": 0.9993,
    "DoS GoldenEye": 0.9934,
    "DoS Hulk": 0.9986,
    "DoS Slowhttptest": 0.9519,
    "DoS slowloris": 0.9754,
    "FTP-Patator": 0.9962,
    "PortScan": 0.9984,
    "SSH-Patator": 0.9992,
    "Web Attack": 0.9257
   }
  },
  "capped_rf_explain_model": {
   "n_test": 145136,
   "accuracy": 0.99735,
   "macro_f1": 0.9713,
   "weighted_f1": 0.99727,
   "macro_recall": 0.9563,
   "per_class_f1": {
    "BENIGN": 0.997,
    "Bot": 0.7812,
    "DDoS": 0.9997,
    "DoS GoldenEye": 0.9951,
    "DoS Hulk": 0.9988,
    "DoS Slowhttptest": 0.9895,
    "DoS slowloris": 0.9944,
    "FTP-Patator": 0.9983,
    "PortScan": 0.9987,
    "SSH-Patator": 0.9866,
    "Web Attack": 0.9449
   }
  }
 },
 "cross_day": [
  {
   "attack": "DDoS",
   "benign_train_day": "Tuesday",
   "benign_test_day": "Monday",
   "attack_recall": 1.0,
   "false_positive_rate_same_day": 0.0,
   "false_positive_rate_other_day": 0.1055,
   "top_false_positive_ports": {
    "443": 2122,
    "80": 1373,
    "22": 57
   }
  },
  {
   "attack": "DDoS",
   "benign_train_day": "Monday",
   "benign_test_day": "Tuesday",
   "attack_recall": 0.9995,
   "false_positive_rate_same_day": 0.0,
   "false_positive_rate_other_day": 0.0,
   "top_false_positive_ports": {}
  },
  {
   "attack": "PortScan",
   "benign_train_day": "Tuesday",
   "benign_test_day": "Monday",
   "attack_recall": 0.9999,
   "false_positive_rate_same_day": 0.0,
   "false_positive_rate_other_day": 0.0019,
   "top_false_positive_ports": {
    "80": 110,
    "443": 78,
    "57316": 1
   }
  },
  {
   "attack": "PortScan",
   "benign_train_day": "Monday",
   "benign_test_day": "Tuesday",
   "attack_recall": 0.9999,
   "false_positive_rate_same_day": 0.0,
   "false_positive_rate_other_day": 0.0001,
   "top_false_positive_ports": {
    "3268": 2,
    "80": 2,
    "21": 1
   }
  }
 ],
 "drift_experiment": [
  {
   "label": "Train Tue only, all features",
   "false_positive_rate": 0.1087
  },
  {
   "label": "Train Tue only, no destination port",
   "false_positive_rate": 0.1065
  },
  {
   "label": "Train Tue only, no port or window sizes",
   "false_positive_rate": 0.1119
  },
  {
   "label": "Train on 3 other days, all features",
   "false_positive_rate": 0.0002
  }
 ],
 "prioritisation": {
  "alerts": 85128,
  "tier_counts": {
   "High": 40381,
   "Critical": 26334,
   "Low": 17706,
   "Medium": 707
  },
  "tier_precision": {
   "Critical": 0.9998,
   "High": 0.9993,
   "Medium": 0.9774,
   "Low": 0.9975
  },
  "min_spearman_across_weight_sets": 0.98,
  "spearman_priority_vs_confidence_only": 0.122
 },
 "data_quality": {
  "rows_after_inf_nan_removal": 2827876,
  "exact_duplicate_rows": 329896,
  "duplicate_share_pct": 11.67,
  "negative_flow_duration_rows": 115,
  "identical_duplicate_columns": [
   "Fwd Header Length.1"
  ],
  "rows_v2": 2497873,
  "dropped_rare_classes": {
   "Infiltration": 36,
   "Heartbleed": 11
  }
 },
 "figures": [
  "alerts_by_class_and_tier.png",
  "cm_multiclass_v1.png",
  "cm_multiclass_v2_grouped.png",
  "feature_importance_top15.png",
  "model_comparison_macro_f1.png",
  "shap_beeswarm_portscan.png",
  "shap_beeswarm_web_attack.png",
  "shap_class_feature_heatmap.png",
  "shap_waterfall_top_alert.png"
 ]
};
