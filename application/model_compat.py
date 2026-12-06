"""Rebuild serialized Python callbacks without changing the saved LIME statistics."""
from functools import partial
import numpy as np


def lime_kernel(distances, kernel_width):
    return np.sqrt(np.exp(-(distances ** 2) / kernel_width ** 2))


def discretize_values(values, boundaries):
    return np.searchsorted(boundaries, values)


def repair_explainer(explainer):
    # The source artifact contains Python 3.9 function bytecode. Its numerical
    # defaults are portable, but executing that bytecode on Python 3.11 is unsafe.
    width = float(explainer.base.kernel_fn.keywords['kernel_width'])
    explainer.base.kernel_fn = partial(lime_kernel, kernel_width=width)
    if explainer.discretizer is not None:
        for feature, callback in list(explainer.discretizer.lambdas.items()):
            boundaries = np.asarray(callback.__defaults__[0], dtype=float).copy()
            explainer.discretizer.lambdas[feature] = partial(discretize_values, boundaries=boundaries)
    return explainer
