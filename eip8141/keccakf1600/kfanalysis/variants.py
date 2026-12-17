"""Build variants shared by build_yul.py, measure_build.py and profile_kf.py.
name: (Yul source suffix, solc CLI flags, standard JSON optimizer settings)."""
VARIANTS = {
    "noopt": ("", [], {"enabled": False}),
    "opt200": ("", ["--optimize"], {"enabled": True, "runs": 200}),
    "opt10k": ("", ["--optimize", "--optimize-runs", "10000"], {"enabled": True, "runs": 10000}),
    "tuned_noopt": ("Tuned", [], {"enabled": False}),
    "tuned_opt200": ("Tuned", ["--optimize"], {"enabled": True, "runs": 200}),
}

def contract(n, variant):
    return f"SlhDsaShake{n}sVerifierKF" + VARIANTS[variant][0]
