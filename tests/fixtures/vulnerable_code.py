"""Code volontairement vulnerable : prouve que Bandit bloque le pipeline.

Ce fichier n'est jamais execute ni deploye.
"""
import pickle
import subprocess


def ping(host):
    # Injection de commande : l'entree utilisateur arrive dans un shell
    return subprocess.call("ping -c 1 " + host, shell=True)


def load_session(data):
    # Deserialisation dangereuse : execution de code arbitraire possible
    return pickle.loads(data)


def calculate(expression):
    # Execution de code arbitraire
    return eval(expression)
