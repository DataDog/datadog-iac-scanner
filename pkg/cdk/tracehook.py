# Unless explicitly stated otherwise all files in this repository are licensed under the Apache-2.0 License.
#
# This product includes software developed at Datadog (https://www.datadoghq.com)  Copyright 2026 Datadog, Inc.
#
# Loaded as sitecustomize by the scanner while it synthesizes a Python AWS CDK
# app: records the Python stack each construct is created from, by construct
# path, in the file DD_IAC_CDK_TRACE_FILE names. It never fails the app.
import os


def _install():
    out = os.environ.get("DD_IAC_CDK_TRACE_FILE")
    if not out:
        return
    try:
        import jsii
        from jsii import _kernel
    except Exception:
        return
    import atexit
    import json
    import traceback

    create = _kernel.Kernel.create
    traces = {}

    def traced(self, klass, obj, *args, **kwargs):
        stack = traceback.extract_stack()[:-1]
        ref = create(self, klass, obj, *args, **kwargs)
        try:
            path = obj.node.path
        except Exception:
            return ref
        if isinstance(path, str) and path not in traces:
            # Library frames are left out: what is left is as deep as the app's own calls.
            traces[path] = [f"{f.name} ({f.filename}:{f.lineno})" for f in reversed(stack) if "site-packages" not in f.filename]
        return ref

    _kernel.Kernel.create = traced
    # jsii binds the kernel's create when it is imported, before this.
    jsii.create = traced.__get__(jsii._runtime.kernel)

    def write():
        try:
            with open(out, "w") as f:
                json.dump(traces, f)
        except Exception:
            pass

    atexit.register(write)


try:
    _install()
except Exception:
    pass
