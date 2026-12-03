"""Backend package for the Intelligent Network Log Monitoring and Cyberattack
Detection System.

The package is intentionally split into small, single-responsibility modules:

* :mod:`src.validator`  - procedural CSV reading, validation and preprocessing.
* :mod:`src.detectors`  - object-oriented detection engine (ABC + subclasses).
* :mod:`src.scoring`    - NumPy statistics and the weighted risk score.
* :mod:`src.processor`  - sequential / threaded / multiprocessing engine.
* :mod:`src.reporter`   - logging, alert management and CSV export.
* :mod:`src.gui`        - the CustomTkinter dashboard.
"""

__version__ = "1.0.0"
