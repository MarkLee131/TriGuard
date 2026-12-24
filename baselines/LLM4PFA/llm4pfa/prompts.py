"""
LLM4PFA prompts (paper Appendix C), verbatim except "C/C++" -> "Java".

Details the paper does not give, and how they are filled (see also baselines/README.md):
  * few-shot examples are mentioned but not given -> not included;
  * [SMT Query Script Generation Rules] are not given -> SMT_RULES below;
  * the "Important:" bullets of the contextual-analysis prompt are elided ("...") -> not included;
  * the script-template prompt is not given -> TEMPLATE_USER.
"""

SMT_RULES = """- Use the z3 Python API (from z3 import *).
- Declare every variable before using it.
- Model Java strings as String and use z3 string operations.
- Model the return value of a function call whose range is unknown as a fresh unconstrained variable.
- The conditional expression must hold on the analyzed path: assert it (s.add(<expression>)), do not only bind it to a Boolean variable."""

# C.1 - variable symbolic range reasoning
VAR_SYSTEM = "You are an expert Java programmer."
VAR_USER = """Task Description: Your goal is to determine the possible value ranges for each variable in {cond} assuming the {P} when {cond} is executed.
Important:
- Analyze each line sequentially through symbolic execution.
- Consider function semantics based on their names.
- Pay special attention to pointer operations and conditions.
- Track how variable ranges change through the execution path.
After the analysis, conclude your answer.
Code Snippet: {code}
Please provide your analysis in clear steps, explaining how you arrived at the value ranges."""

# C.1 - contextual analysis (function call return value)
CTX_SYSTEM = "You are an expert Java programmer."
CTX_USER = """Task Description: Given the function {name} with body {body}, your goal is to determine the possible value ranges for the function return value when {P}. If the value range cannot be directly determined and further investigation in deeper function is required, please use the search_context tool to retrieve the function body for further analysis.
Code Snippet: {code}
Please provide your analysis in clear steps, explaining how you arrived at the value ranges."""

SEARCH_CONTEXT_TOOL = {
    "type": "function",
    "function": {
        "name": "search_context",
        "description": "Retrieve the body of a function from the source code repository.",
        "parameters": {
            "type": "object",
            "properties": {"function_name": {"type": "string", "description": "Name of the function."}},
            "required": ["function_name"],
        },
    },
}

# Fig. 4 - script template generation (prompt not given in the paper)
TEMPLATE_SYSTEM = "You are an SMT constraint expert."
TEMPLATE_USER = ("Generate a Python template of the SMT query script, including only the imported packages "
                 "and the constraint solver definitions (no variables and no constraints).")

# C.2 - SMT constraints generation
SMT_SYSTEM = "You are an SMT constraint expert."
SMT_USER = """Task Description: Convert the following Java conditional expressions into Z3 SMT solver constraints: {exprs}
When generating Z3 SMT solver scripts, follow these critical guidelines:
{rules}
Return only the executable Z3 constraints in the following format:
```python
var_name1 = Int('var 1')
var_name2 = Bool('var 2')
s.add(constraint 1)
s.add(constraint 2)
...
```"""

# C.2 - script merging
MERGE_SYSTEM = "You are an expert Z3 constraint solver."
MERGE_USER = """Task Description: I'll provide a Z3 constraint script and a set of additional constraints. Please combine them into a single script and keeping all existing constraints (both from the original script and the new constraint sets). If any new constraints are missing variable definitions, make sure to add or modify the necessary declarations. Return your solution as a function named check_constraints() that returns a boolean indicating whether the constraints are satisfiable. The function should be ready to execute and no imports or extra content needed.
Original Z3 script: {script}
Additional Constraint Set: {constraints}"""

# C.2 - script fix
FIX_USER = """Task Description: The Z3 script you generated contains errors. Please fix and regenerate the Z3 Python script. The script should be directly executable.
Error details: {error}
Additional Requirements: {rules}"""
