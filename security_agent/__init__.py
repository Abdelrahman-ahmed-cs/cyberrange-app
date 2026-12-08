"""CyberRange security review agent.

The agent looks only at the files and lines a pull request changes, runs
external scanners over them, folds their output into one finding format,
correlates duplicates, checks each finding against the code around it, maps
what survives to STRIDE, and writes a Markdown report and a JSON report.

It never edits, commits or merges source code. Every finding is a proposal
for a human reviewer to accept or reject.
"""

__version__ = "1.0.0"
