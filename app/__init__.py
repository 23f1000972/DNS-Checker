import warnings

# dnspython imports DSA support from `cryptography`, which emits a deprecation warning.
warnings.filterwarnings("ignore", message=".*DSA is deprecated.*")
