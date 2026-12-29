"""Optional offline review of measured 512 x 243 RGB spectrograms.

Compare only images with the same sensor settings, orientation and palette.
No inversion of the colour scale or physical power estimate is attempted.
"""
from dataclasses import dataclass


def features(image):
    import numpy as np

    if (image.shape != (512, 243, 3) or image.dtype.kind not in "iu"
            or image.min() < 0 or image.max() > 255):
        raise ValueError("Expected integer RGB channels in [0, 255] on the native grid.")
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

    def score(self, vector):
        import numpy as np

        if vector.shape != self.center.shape or not np.isfinite(vector).all():
            raise ValueError("Invalid colour feature vector.")
        z = np.abs((vector - self.center) / self.scale)
        # Combine the peak with the upper tail to retain broad, weaker changes.
        return float(z.max() + np.partition(z, -32)[-32:].mean())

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
