# Model artifacts

No pretrained model binaries or manifest are included in this source release.
Without a model manifest the gateway runs deterministic rules, reporting models as not loaded. Downstream CRS enforcement is independent.

To restore advisory scores, provide your own trusted, locally generated serving bundle with logistic_text.joblib, random_forest.joblib, hist_gradient_boosting.joblib and manifest.json. Preserve input feature ordering and match every SHA-256 entry. Never deserialize untrusted joblib files.

The evaluated October bundle was excluded from the uploaded export. The final results cannot be reproduced from source alone without those artifacts and the documented datasets.
