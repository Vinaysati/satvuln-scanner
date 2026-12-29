"""Colour-invariant axis summaries for a fixed RGB spectrogram palette."""


def structure(image):
    import numpy as np

    x = image.astype(np.float64)
    # Preserve the temporal order and look for brief synchronous changes
    # over the passband, including changes that average away in a tile.
    profile = x.mean(axis=1)
    time = x.mean(axis=0)
    change = np.diff(time, axis=0)
    base = np.concatenate([profile.mean(axis=0), profile.std(axis=0),
                           x.std(axis=(0, 1)), x.std(axis=1).mean(axis=0)])
    temporal = np.concatenate([time.std(axis=0), np.ptp(time, axis=0),
                               np.abs(change).max(axis=0), change.std(axis=0)])
    # Scale-local transient energy relative to each row's temporal mean.
    residual = x - profile[:, None, :]
    tiles = []
    for width, duration in ((4, 1), (8, 3), (32, 9), (128, 3)):
        z = residual.reshape(512 // width, width, 243 // duration, duration, 3).mean(axis=(1, 3))
        z = np.abs(z).reshape(-1, 3)
        tiles.extend([z.mean(axis=0), z.std(axis=0), z.max(axis=0),
                      np.partition(z, -16, axis=0)[-16:].mean(axis=0)])
    # Frequency structure and temporal continuity at short and long lags.
    lags = []
    for lag in (1, 2, 8, 32):
        for d in (x[lag:] - x[:-lag], x[:, lag:] - x[:, :-lag]):
            lags.append((d*d).mean(axis=(0, 1)))
    # Reveal a sustained low-contrast change spanning several adjacent bins.
    pooled = []
    for width in (8, 32, 128):
        pooled.append(profile.reshape(-1, width, 3).mean(axis=1).ravel())
    return [base, temporal, np.concatenate(tiles), np.concatenate(lags), np.concatenate(pooled)]
