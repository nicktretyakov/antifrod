use smartcore::{
    ensemble::random_forest_classifier::{RandomForestClassifier, RandomForestClassifierParameters},
    linalg::basic::matrix::DenseMatrix,
};

pub type RfModel = RandomForestClassifier<f64, i32, DenseMatrix<f64>, Vec<i32>>;

pub fn train_initial_model() -> RfModel {
    // Признаки: [ip_rate_10s, avg_delta_ms, device_risk_score]
    let features = DenseMatrix::from_2d_vec(&vec![
        vec![1.0, 2500.0, 0.0],
        vec![2.0, 1900.0, 0.0],
        vec![3.0, 3200.0, 0.0],
        vec![15.0, 120.0, 70.0],
        vec![25.0, 80.0, 85.0],
        vec![12.0, 200.0, 65.0],
    ]);
    // 0 — норма, 1 — аномалия (фрод)
    let labels = vec![0, 0, 0, 1, 1, 1];

    RandomForestClassifier::fit(
        &features,
        &labels,
        RandomForestClassifierParameters::default().with_n_trees(30),
    )
    .expect("failed to train initial ML model")
}

pub fn predict_anomaly(model: &RfModel, ip_rate: f64, avg_delta_ms: f64, device_risk: f64) -> bool {
    let sample = DenseMatrix::from_2d_vec(&vec![vec![ip_rate, avg_delta_ms, device_risk]]);
    model
        .predict(&sample)
        .ok()
        .and_then(|res| res.first().copied())
        == Some(1)
}
