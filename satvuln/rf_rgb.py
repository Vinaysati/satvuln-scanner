"""Optional offline review of measured 512 x 243 RGB spectrograms.

Compare only images with the same sensor settings, orientation and palette.
No inversion of the colour scale or physical power estimate is attempted.
"""
from dataclasses import dataclass


def _validate(image):
    if (image.shape != (512, 243, 3) or image.dtype.kind not in "iu"
            or image.min() < 0 or image.max() > 255):
        raise ValueError("Expected integer RGB channels in [0, 255] on the native grid.")


def features(image):
    import numpy as np

    _validate(image)
    # Persistent frequency structure, temporal modulation, and local bursts.
    x = image.astype(np.float64)
    patches = x.reshape(64, 8, 27, 9, 3).mean(axis=(1, 3))
    return np.concatenate([x.mean(axis=1), x.std(axis=1),
                           patches.min(axis=1), patches.max(axis=1),
                           x.mean(axis=0)]).ravel()


@dataclass(frozen=True)
class Reference:
    center: object
    scale: object
    limit: float
    tail: int = 32

    def score(self, vector):
        import numpy as np

        if vector.shape != self.center.shape or not np.isfinite(vector).all():
            raise ValueError("Invalid colour feature vector.")
        z = np.abs((vector - self.center) / self.scale)
        # Combine the peak with the upper tail to retain broad, weaker changes.
        return float(z.max() + np.partition(z, -self.tail)[-self.tail:].mean())

    def review(self, image):
        score = self.score(features(image))
        return dict(status="review" if score > self.limit else "no-pattern",
                    score=score, limit=self.limit)


def calibrate(reference, controls):
    """Fit robust location and scale, then set a separate clean-control ceiling."""
    import numpy as np

    if len(reference) < 32 or len(controls) < 100:
        raise ValueError("Supply at least 32 reference and 100 separate calibration images.")
    vectors = np.stack([features(x) for x in reference])
    center = np.median(vectors, axis=0)
    scale = np.maximum(1.0, 1.4826 * np.median(np.abs(vectors - center), axis=0))
    model = Reference(center, scale, 0.0)
    return Reference(center, scale, max(model.score(features(x)) for x in controls))


@dataclass(frozen=True)
class SupervisedReference:
    baseline: Reference
    classifier: object
    vote_limit: float
    lag_reference: Reference

    def review(self, image):
        from .rf_structure import LAG_FEATURES, structure

        result = self.baseline.review(image)
        if result["status"] == "review":
            return dict(result, method="colour-distance")
        vector = structure(image)
        vote = float(self.classifier.predict_proba(vector[None, :])[0, 1])
        lag = self.lag_reference.score(vector[-LAG_FEATURES:])
        corroborated = vote > 0.8 and lag > self.lag_reference.limit
        flagged = vote > self.vote_limit or corroborated
        return dict(result, status="review" if flagged else "no-pattern",
                    method="temporal-structure" if flagged else None,
                    vote=vote, vote_limit=self.vote_limit, lag_score=lag,
                    lag_limit=self.lag_reference.limit, corroborated=corroborated)


def fit_supervised(reference, controls, affected):
    """Fit on disjoint same-palette training recordings. Never pass test images.

    The extra vote can only add notices. The clean calibration set stays out
    of the classifier fit. Scores are tree votes, not calibrated probabilities.
    """
    import numpy as np
    from sklearn.ensemble import ExtraTreesClassifier
    from .rf_structure import LAG_FEATURES, structure

    baseline = calibrate(reference, controls)
    rows = [structure(image) for image in reference]
    for image in affected:
        _validate(image)
        rows.append(structure(image))
    if len(rows) - len(reference) < 32:
        raise ValueError("Supply at least 32 affected training recordings.")
    classifier = ExtraTreesClassifier(n_estimators=256, random_state=7,
                                      class_weight="balanced", n_jobs=2)
    classifier.fit(np.stack(rows), np.arange(len(rows)) >= len(reference))
    calibration = np.stack([structure(x) for x in controls])
    scores = classifier.predict_proba(calibration)[:, 1]
    limit = max(0.90, float(scores.max()) + 0.10)
    lags = np.stack(rows[:len(reference)])[:, -LAG_FEATURES:]
    center = np.median(lags, axis=0)
    scale = np.maximum(1e-6, 1.4826 * np.median(np.abs(lags - center), axis=0))
    lag = Reference(center, scale, 0.0, tail=6)
    ceiling = max(lag.score(x[-LAG_FEATURES:]) for x in calibration)
    lag = Reference(center, scale, 1.25 * ceiling, tail=6)
    return SupervisedReference(baseline, classifier, min(limit, 1.0), lag)
