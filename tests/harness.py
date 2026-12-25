#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Shared by the tests: loads a memory image once, then runs a plugin on it again and
again with chosen addresses made unreadable or given other contents."""

import io
import logging
import pathlib
import signal

import volatility3.plugins
import volatility3.symbols
from volatility3 import framework
from volatility3.framework import automagic, constants, contexts, exceptions
from volatility3.framework import interfaces, plugins
from volatility3.framework.automagic import stacker
from volatility3.framework.layers import linear

REPO = pathlib.Path(__file__).resolve().parent.parent
PAGE = 0x1000
RUN_LIMIT = 60  # seconds for one plugin run; a normal run takes about one


def _too_long(*_):
    raise TimeoutError(f"no end after {RUN_LIMIT} seconds")


signal.signal(signal.SIGALRM, _too_long)


class MemoryFile(io.BytesIO, interfaces.plugins.FileHandlerInterface):
    """Keeps the files of --dump in memory."""

    files = {}

    def __init__(self, filename):
        io.BytesIO.__init__(self)
        interfaces.plugins.FileHandlerInterface.__init__(self, filename)

    def close(self):
        if not self.closed:
            self.files[self.preferred_filename] = self.getvalue().decode()
        super().close()


class Warnings(logging.Handler):
    """Collects what a user sees without -v: messages of level WARNING and above."""

    def __init__(self):
        super().__init__(logging.WARNING)
        self.text = []

    def emit(self, record):
        self.text.append(record.getMessage())


def set_up(args):
    """Use the plugins, symbols and cache named on the command line."""
    volatility3.plugins.__path__ = [args.plugins] + constants.PLUGINS_PATH
    volatility3.symbols.__path__ = [args.symbols] + constants.SYMBOL_BASEPATHS
    if args.cache_path:
        constants.CACHE_PATH = args.cache_path
    framework.require_interface_version(2, 0, 0)
    framework.import_files(volatility3.plugins, True)  # as vol.py does


class Image:
    """One memory image and the plugin to run on it."""

    def __init__(self, image, plugin_class, isf_option, isf):
        self.cls = plugin_class
        self.isf_option, self.isf = isf_option, isf
        name = plugin_class.__name__
        self.context = contexts.Context()
        available = automagic.available(self.context)  # also loads the stackers
        image = pathlib.Path(image).resolve()
        self.context.config["automagic.LayerStacker.single_location"] = image.as_uri()
        self.context.config["automagic.LayerStacker.stackers"] = (
            stacker.choose_os_stackers(self.cls)
        )
        self.context.config[f"plugins.{name}.{isf_option}"] = isf.as_uri()
        self.plugin = plugins.construct_plugin(
            self.context,
            automagic.choose_automagic(available, self.cls),
            self.cls,
            "plugins",
            lambda *_: None,
            MemoryFile,
        )
        self.plugin.config["dump"] = True
        self.log = Warnings()
        logging.getLogger("volatility3").addHandler(self.log)
        logging.getLogger("volatility3").propagate = False

        kernel = self.context.modules[self.plugin.config["kernel"]]
        self.layer = self.context.layers[kernel.layer_name]
        self.holes = []
        self.patches = {}  # address: bytes, for pointers and lengths that are garbage
        self._break_layer()

    def _break_layer(self):
        """Make the kernel layer refuse the addresses in self.holes, like missing pages."""
        layer, original, holes = self.layer, self.layer._mapping, self.holes

        def mapping(offset, length, ignore_errors=False):
            start, end = offset, offset + max(length, 1)
            for low, high in sorted(holes):
                if high <= start or low >= end:
                    continue
                if low > start:
                    yield from original(start, low - start, ignore_errors)
                if not ignore_errors:
                    raise exceptions.InvalidAddressException(
                        layer.name, max(low, start), "removed by the test"
                    )
                start = high
            if start < end:
                yield from original(start, end - start if length else 0, ignore_errors)

        read = layer.read

        def patched_read(offset, length, pad=False):
            data = bytearray(read(offset, length, pad))
            for address, value in self.patches.items():
                low, high = (
                    max(offset, address),
                    min(offset + length, address + len(value)),
                )
                if low < high:
                    data[low - offset : high - offset] = value[
                        low - address : high - address
                    ]
            return bytes(data)

        layer._mapping = mapping
        layer.read = patched_read

    def run(self, *holes, isf=None, patches=None, plugin=None):
        """The rows, the visible messages, and the lines of the key file."""
        plugin = plugin or self.plugin
        self.holes[:] = holes
        self.patches = patches or {}
        linear.LinearlyMappedLayer.read.cache_clear()  # or it returns old data
        self.log.text = []
        MemoryFile.files = {}
        plugin.config[self.isf_option] = pathlib.Path(isf or self.isf).as_uri()
        rows = []
        space = self.context.symbol_space
        before = set(space)
        signal.alarm(RUN_LIMIT)
        try:
            grid = plugin.run()
            names = [column.name for column in grid.columns]
            grid.populate(
                lambda node, _: rows.append(dict(zip(names, node.values))), None
            )
        finally:
            signal.alarm(0)
            # Every run loads the module ISF again; without this, memory runs out.
            for table in set(space) - before:
                space.remove(table)
            self.holes[:] = []
            self.patches = {}
        lines = MemoryFile.files.get("smb2_seskey_list", "").split()
        return rows, "\n".join(self.log.text), lines


def absent(value):
    return isinstance(value, interfaces.renderers.BaseAbsentValue)


def check(condition, message):
    if not condition:
        raise AssertionError(message)
