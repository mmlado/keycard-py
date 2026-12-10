import os
import sys

# Sphinx runs this file with docs/ as the working directory.
sys.path.insert(0, os.path.abspath('..'))

project = 'KeyCard.py'
copyright = '2025, mmlado'
author = 'mmlado'

extensions = [
    'sphinx.ext.autodoc',
    # Before sphinx_autodoc_typehints, which needs napoleon's converted docs.
    'sphinx.ext.napoleon',
    'sphinx_autodoc_typehints',
]

templates_path = ['_templates']
exclude_patterns = []

html_theme = 'alabaster'
html_static_path = ['_static']
