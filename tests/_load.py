import importlib.machinery
import importlib.util
import os

CVENV_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "cvenv")


def load_cvenv():
    loader = importlib.machinery.SourceFileLoader("cvenv_mod", CVENV_PATH)
    spec = importlib.util.spec_from_loader("cvenv_mod", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod
