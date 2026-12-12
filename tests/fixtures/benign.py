"""Function names that contain 'exec' must not be treated as dynamic execution."""


def cmd_exec(command: str) -> str:
    return command


def payload_exec(value: str) -> str:
    return value


def execute(value: str) -> str:
    return value
