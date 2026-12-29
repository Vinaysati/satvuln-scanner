"""Structure summaries for a fixed RGB spectrogram palette."""


LAG_FEATURES = 18


def structure(image):
    import numpy as np

    x = image.astype(np.float64)
    profile = x.mean(axis=1)
    time = x.mean(axis=0)
    change = np.diff(time, axis=0)
    base = [profile.mean(axis=0), profile.std(axis=0), x.std(axis=(0, 1)),
            x.std(axis=1).mean(axis=0), time.std(axis=0), np.ptp(time, axis=0),
            np.abs(change).max(axis=0), change.std(axis=0)]
    # Time-local evidence across sub-bands. Short and long differences
    # distinguish changes present across the band from isolated spikes.
    for bands in (1, 4, 16):
        z = x.reshape(bands, 512 // bands, 243, 3).mean(axis=1)
        z -= z.mean(axis=1, keepdims=True)
        power = np.abs(np.fft.rfft(z, axis=1)[:, 1:]) ** 2
        for v in [z.std(axis=1), np.ptp(z, axis=1), power.max(axis=1),
                  power[:, :8].sum(axis=1), power[:, 8:32].sum(axis=1),
                  power[:, 32:].sum(axis=1)]:
            base.extend([v.max(axis=0), v.mean(axis=0)] if bands > 1 else [v[0]])
        for lag in (1, 2, 4, 8):
            d = z[:, lag:] - z[:, :-lag]
            base.extend([d.std(axis=(0, 1)), np.abs(d).max(axis=(0, 1))])
    # Keep the last 18 channel-wise lag energies together for a separate
    # check of changes in the local smoothness of the spectrum.
    for lag in (1, 2, 8):
        for d in (x[lag:] - x[:-lag], x[:, lag:] - x[:, :-lag]):
            base.append((d*d).mean(axis=(0, 1)))
    return np.concatenate(base)
