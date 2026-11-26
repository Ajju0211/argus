"""Simulation subsystem for ARGUS offline/test execution (D-04, LE-02).

This package isolates canned/simulated model planning and tool output generation
so that live execution paths never import or silently fall back to simulation.
"""

from engine.simulation.executor import SimulationToolExecutor, simulate_or_probe_tool
from engine.simulation.planner import SimulationPlanner, default_mock_model_gateway

__all__ = [
    "SimulationPlanner",
    "SimulationToolExecutor",
    "default_mock_model_gateway",
    "simulate_or_probe_tool",
]

