/*
 * tincstack for Android
 * Copyright (C) 2026 tincstack contributors
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package org.pacien.tincapp.activities.config

import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.InputType
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.widget.LinearLayout
import androidx.activity.OnBackPressedCallback
import androidx.appcompat.app.AlertDialog
import androidx.core.view.isVisible
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.google.android.material.chip.Chip
import com.google.android.material.chip.ChipGroup
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import org.pacien.tincapp.R
import org.pacien.tincapp.activities.BaseActivity
import org.pacien.tincapp.commands.Executor
import org.pacien.tincapp.context.AppPaths
import org.pacien.tincapp.data.TincYaml
import org.pacien.tincapp.databinding.ActivityConfigEditorBinding
import org.pacien.tincapp.databinding.ConfigKeyItemBinding
import org.pacien.tincapp.databinding.DialogAddKeyBinding
import org.pacien.tincapp.extensions.Java.defaultMessage
import org.pacien.tincapp.extensions.Java.exceptionallyAccept
import org.pacien.tincapp.service.TincVpnService
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Interactive configuration editor for a network's `tinc.yaml`:
 *
 *  - **Per-section / Per-node Scope Tabs**:
 *    - `⚙ Options`: global network options (`Mode`, `Port`, `ConnectTo`, `Transports`, etc.)
 *    - `📱 <own> (this device)`: this phone's host record (`Subnet`, `Port`, public keys, etc.)
 *    - `🖥 <peer>`: individual editor for each peer node (`Address`, `Port`, `HttpsPort`,
 *      `QuicPort`, `ObfsPort`, `PreferredTransport`, `Subnet`, etc.)
 *    - `📋 All sections`: unified view with headers
 *    - `📄 Raw YAML`: direct `tinc.yaml` text editor with syntax validation
 *    - `+ Add node`: create a new peer node section (`hosts.<node>`)
 *  - **Quick-Add Strip & Smart Parameter Dialog**:
 *    - Shows one-tap chips for common missing parameters in the current scope
 *    - Provides parameter presets, descriptions, and quick-value chips (`quic`, `https`, `obfs`, `yes`/`no`, peer names)
 */
class ConfigEditorActivity : BaseActivity() {
  private lateinit var binding: ActivityConfigEditorBinding
  override val snackbarRoot: View get() = binding.configRoot
  private var netName: String = ""
  private val focusNode by lazy { intent?.getStringExtra(EXTRA_FOCUS_NODE) }
  private val yaml by lazy { TincYaml(AppPaths.tincYamlFile(netName)) }
  private lateinit var draftVm: EditorDraftViewModel
  private lateinit var stanza: String
  private var ownNode: String? = null
  private val saving = AtomicBoolean(false)

  private val adapter = Adapter()
  private val allRows = mutableListOf<Row>()
  private val visibleRows = mutableListOf<Row>()
  private val removedRows = mutableListOf<Row>()
  private val knownNodes = mutableListOf<String>()
  private val initialNodes = mutableSetOf<String>()
  private val deletedNodes = mutableSetOf<String>()

  private var rawOriginalText: String = ""
  private var rawPendingText: String? = null
  private var suppressRawWatcher = false

  private var currentScope: Scope = Scope.Options
  private val dirty = AtomicBoolean(false)

  sealed class Scope {
    object Options : Scope()
    data class Node(val name: String) : Scope()
    object All : Scope()
    object RawYaml : Scope()
  }

  data class KeySpec(
    val name: String,
    val description: String,
    val defaultSuggestion: String = "",
    val valuePresets: (peers: List<String>) -> List<String> = { emptyList() },
  )

  data class Row(
    val kind: Kind,
    val sectionTitle: Int,
    val sectionSort: Int,
    val net: String,
    val node: String?,
    val k: String,
    val original: String,
    val header: Boolean = false,
    val headerText: String = "",
    val newlyAdded: Boolean = false,
  ) {
    var pending: String? = null
    fun key() = k
    fun value() = pending ?: original
    fun set(v: String) {
      pending = v
    }

    fun changed(): Boolean = !header && (
      (pending != null && pending != original) ||
        (newlyAdded && value().isNotBlank())
      )

    enum class Kind { OPTION, HOST, HEADER }

    fun copyRow(): Row = copy().also { it.pending = this.pending }
  }

  class EditorDraftViewModel : ViewModel() {
    var initialized: Boolean = false
    var netName: String = ""
    var stanza: String = ""
    var ownNode: String? = null
    var allRows: List<Row> = emptyList()
    var removedRows: List<Row> = emptyList()
    var knownNodes: List<String> = emptyList()
    var initialNodes: Set<String> = emptySet()
    var deletedNodes: Set<String> = emptySet()
    var rawOriginalText: String = ""
    var rawPendingText: String? = null
    var currentScope: Scope = Scope.Options
    var dirty: Boolean = false
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    super.onCreate(savedInstanceState)
    val extraNet = intent?.getStringExtra(EXTRA_NET_NAME)?.takeIf { it.isNotBlank() }
    if (extraNet == null) {
      finish()
      return
    }
    netName = extraNet
    draftVm = ViewModelProvider(this)[EditorDraftViewModel::class.java]
    binding = ActivityConfigEditorBinding.inflate(layoutInflater)
    setContentView(binding.root)
    setupToolbar(binding.toolbar, up = true)
    supportActionBar?.subtitle = netName

    binding.configList.layoutManager = LinearLayoutManager(this)
    binding.configList.adapter = adapter
    binding.configSave.isEnabled = false

    binding.configAdd.setOnClickListener {
      val targetNode = (currentScope as? Scope.Node)?.name
      addKeyDialog(preselectedNode = targetNode)
    }
    binding.configSave.setOnClickListener { save() }

    binding.configRawEdit.addTextChangedListener(SimpleWatcher { s ->
      if (suppressRawWatcher) return@SimpleWatcher
      val text = s?.toString().orEmpty()
      rawPendingText = text
      binding.configRawLayout.error = null
      if (text != rawOriginalText) markDirty()
    })

    onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
      override fun handleOnBackPressed() {
        if (dirty.get()) confirmDiscardAndFinish() else finish()
      }
    })

    stanza = netName
    if (draftVm.initialized && draftVm.netName == netName) {
      restoreFromViewModel()
    } else if (savedInstanceState != null && restoreFromBundle(savedInstanceState)) {
      syncToViewModel()
    } else {
      loadFromDiskAsync()
    }
  }

  override fun onSaveInstanceState(outState: Bundle) {
    syncToViewModel()
    super.onSaveInstanceState(outState)
    outState.putBoolean(STATE_HAS_DRAFT, draftVm.initialized)
    if (!draftVm.initialized) return
    outState.putString(STATE_STANZA, stanza)
    outState.putString(STATE_OWN_NODE, ownNode)
    outState.putBoolean(STATE_DIRTY, dirty.get())
    outState.putStringArrayList(STATE_KNOWN_NODES, ArrayList(knownNodes))
    outState.putStringArrayList(STATE_INITIAL_NODES, ArrayList(initialNodes))
    outState.putStringArrayList(STATE_DELETED_NODES, ArrayList(deletedNodes))
    when (val s = currentScope) {
      Scope.Options -> outState.putString(STATE_SCOPE_KIND, "options")
      Scope.All -> outState.putString(STATE_SCOPE_KIND, "all")
      Scope.RawYaml -> outState.putString(STATE_SCOPE_KIND, "raw")
      is Scope.Node -> {
        outState.putString(STATE_SCOPE_KIND, "node")
        outState.putString(STATE_SCOPE_NODE, s.name)
      }
    }
    outState.putStringArrayList(STATE_ALL_ROWS, encodeRowsForBundle(allRows))
    outState.putStringArrayList(STATE_REMOVED_ROWS, encodeRowsForBundle(removedRows))
    if (rawOriginalText.length <= MAX_BUNDLE_TEXT_CHARS) {
      outState.putString(STATE_RAW_ORIGINAL, rawOriginalText)
    }
    val pendingRaw = rawPendingText
    if (pendingRaw != null && pendingRaw.length <= MAX_BUNDLE_TEXT_CHARS) {
      outState.putString(STATE_RAW_PENDING, pendingRaw)
    }
  }

  private fun syncToViewModel() {
    if (!::draftVm.isInitialized) return
    draftVm.netName = netName
    draftVm.stanza = if (::stanza.isInitialized) stanza else netName
    draftVm.ownNode = ownNode
    draftVm.allRows = allRows.map { it.copyRow() }
    draftVm.removedRows = removedRows.map { it.copyRow() }
    draftVm.knownNodes = knownNodes.toList()
    draftVm.initialNodes = initialNodes.toSet()
    draftVm.deletedNodes = deletedNodes.toSet()
    draftVm.rawOriginalText = rawOriginalText
    draftVm.rawPendingText = rawPendingText
    draftVm.currentScope = currentScope
    draftVm.dirty = dirty.get()
  }

  private fun restoreFromViewModel() {
    stanza = draftVm.stanza
    ownNode = draftVm.ownNode
    allRows.clear()
    allRows.addAll(draftVm.allRows.map { it.copyRow() })
    removedRows.clear()
    removedRows.addAll(draftVm.removedRows.map { it.copyRow() })
    knownNodes.clear()
    knownNodes.addAll(draftVm.knownNodes)
    initialNodes.clear()
    initialNodes.addAll(draftVm.initialNodes)
    deletedNodes.clear()
    deletedNodes.addAll(draftVm.deletedNodes)
    rawOriginalText = draftVm.rawOriginalText
    rawPendingText = draftVm.rawPendingText
    currentScope = draftVm.currentScope
    dirty.set(draftVm.dirty)
    binding.configSave.isEnabled = draftVm.dirty

    suppressRawWatcher = true
    binding.configRawEdit.setText(rawPendingText ?: rawOriginalText)
    suppressRawWatcher = false

    invalidateOptionsMenu()
    renderScopeChips()
    applyScope()
  }

  private fun encodeRowsForBundle(rows: List<Row>): ArrayList<String> {
    val out = ArrayList<String>(rows.size)
    for (r in rows) {
      if (r.header) continue
      // Tab-separated fields; values in form rows are single-line scalars
      val kindStr = if (r.kind == Row.Kind.OPTION) "O" else "H"
      val nodeStr = r.node.orEmpty()
      val newStr = if (r.newlyAdded) "1" else "0"
      val hasPending = if (r.pending != null) "1" else "0"
      val origEsc = r.original.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
      val pendEsc = (r.pending ?: "").replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")
      out.add("$kindStr\t${r.net}\t$nodeStr\t${r.k}\t$newStr\t$hasPending\t$origEsc\t$pendEsc")
    }
    return out
  }

  private fun unescapeBundleField(s: String): String = buildString(s.length) {
    var i = 0
    while (i < s.length) {
      val c = s[i]
      if (c == '\\' && i + 1 < s.length) {
        when (val next = s[i + 1]) {
          't' -> append('\t')
          'n' -> append('\n')
          '\\' -> append('\\')
          else -> append(next)
        }
        i += 2
      } else {
        append(c)
        i++
      }
    }
  }

  private fun decodeRowsFromBundle(encoded: List<String>?): List<Row> {
    if (encoded == null) return emptyList()
    return encoded.mapNotNull { line ->
      val parts = line.split('\t', limit = 8)
      if (parts.size < 8) return@mapNotNull null
      val isOpt = parts[0] == "O"
      Row(
        kind = if (isOpt) Row.Kind.OPTION else Row.Kind.HOST,
        sectionTitle = if (isOpt) R.string.config_section_options else R.string.config_section_hosts,
        sectionSort = if (isOpt) 0 else 1,
        net = parts[1],
        node = parts[2].ifEmpty { null },
        k = parts[3],
        original = unescapeBundleField(parts[6]),
        newlyAdded = parts[4] == "1",
      ).apply {
        if (parts[5] == "1") {
          pending = unescapeBundleField(parts[7])
        }
      }
    }
  }

  private fun restoreFromBundle(state: Bundle): Boolean {
    if (!state.getBoolean(STATE_HAS_DRAFT, false)) return false
    stanza = state.getString(STATE_STANZA) ?: netName
    ownNode = state.getString(STATE_OWN_NODE)
    allRows.clear()
    allRows.addAll(decodeRowsFromBundle(state.getStringArrayList(STATE_ALL_ROWS)))
    removedRows.clear()
    removedRows.addAll(decodeRowsFromBundle(state.getStringArrayList(STATE_REMOVED_ROWS)))
    knownNodes.clear()
    knownNodes.addAll(state.getStringArrayList(STATE_KNOWN_NODES).orEmpty())
    initialNodes.clear()
    initialNodes.addAll(state.getStringArrayList(STATE_INITIAL_NODES).orEmpty())
    deletedNodes.clear()
    deletedNodes.addAll(state.getStringArrayList(STATE_DELETED_NODES).orEmpty())
    rawOriginalText = state.getString(STATE_RAW_ORIGINAL).orEmpty()
    rawPendingText = state.getString(STATE_RAW_PENDING)
    currentScope = when (state.getString(STATE_SCOPE_KIND)) {
      "all" -> Scope.All
      "raw" -> Scope.RawYaml
      "node" -> Scope.Node(state.getString(STATE_SCOPE_NODE).orEmpty())
      else -> Scope.Options
    }
    val wasDirty = state.getBoolean(STATE_DIRTY, false)
    dirty.set(wasDirty)
    binding.configSave.isEnabled = wasDirty
    draftVm.initialized = true

    suppressRawWatcher = true
    binding.configRawEdit.setText(rawPendingText ?: rawOriginalText)
    suppressRawWatcher = false

    invalidateOptionsMenu()
    renderScopeChips()
    applyScope()
    return true
  }

  override fun onOptionsItemSelected(item: MenuItem): Boolean {
    if (item.itemId == android.R.id.home && dirty.get()) {
      confirmDiscardAndFinish()
      return true
    }
    if (item.itemId == MENU_DELETE_NODE) {
      val targetNode = (currentScope as? Scope.Node)?.name ?: return true
      confirmDeleteNode(targetNode)
      return true
    }
    return super.onOptionsItemSelected(item)
  }

  /** "Delete node" lives in the toolbar, scoped to a non-own node tab: a third
      button in the bottom bar squeezed Save on narrow screens. */
  override fun onCreateOptionsMenu(menu: Menu): Boolean {
    menu.add(Menu.NONE, MENU_DELETE_NODE, Menu.NONE, R.string.config_delete_node_action)
    return true
  }

  override fun onPrepareOptionsMenu(menu: Menu): Boolean {
    val scope = currentScope
    menu.findItem(MENU_DELETE_NODE)?.isVisible =
      scope is Scope.Node && scope.name != ownNode
    return true
  }

  private fun confirmDiscardAndFinish() {
    MaterialAlertDialogBuilder(this)
      .setTitle(R.string.config_unsaved_title)
      .setMessage(R.string.config_unsaved_msg)
      .setNegativeButton(R.string.action_cancel, null)
      .setPositiveButton(R.string.config_action_discard) { _, _ -> finish() }
      .show()
  }

  private data class LoadedSnapshot(
    val resolvedStanza: String,
    val rawText: String,
    val own: String?,
    val nodes: List<String>,
    val rows: List<Row>,
  )

  private fun loadFromDiskAsync() {
    Executor.supplyAsyncTask {
      val resolvedStanza = yaml.resolveNetwork(netName)
      val rawText = yaml.readRawText()
      val own = yaml.optionValue(resolvedStanza, "Name")
      val rows = mutableListOf<Row>()
      for ((k, v) in yaml.options(resolvedStanza)) {
        rows.add(
          Row(
            kind = Row.Kind.OPTION,
            sectionTitle = R.string.config_section_options,
            sectionSort = 0,
            net = resolvedStanza,
            node = null,
            k = k,
            original = TincYaml.valuesOf(v).joinToString(", "),
          )
        )
      }
      val nodes = yaml.hostNames(resolvedStanza)
      for (node in nodes) {
        val text = yaml.hostText(resolvedStanza, node) ?: continue
        for ((k, vals) in TincYaml.parseHostMultiKeyValues(text)) {
          rows.add(
            Row(
              kind = Row.Kind.HOST,
              sectionTitle = R.string.config_section_hosts,
              sectionSort = 1,
              net = resolvedStanza,
              node = node,
              k = k,
              original = vals.joinToString(", "),
            )
          )
        }
      }
      LoadedSnapshot(resolvedStanza, rawText, own, nodes, rows)
    }.thenAccept { snap ->
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        stanza = snap.resolvedStanza
        allRows.clear()
        visibleRows.clear()
        removedRows.clear()
        knownNodes.clear()
        initialNodes.clear()
        deletedNodes.clear()

        rawOriginalText = snap.rawText
        rawPendingText = null
        suppressRawWatcher = true
        binding.configRawEdit.setText(rawOriginalText)
        suppressRawWatcher = false

        ownNode = snap.own
        allRows.addAll(snap.rows)
        knownNodes.addAll(snap.nodes)
        initialNodes.addAll(snap.nodes)

        val targetFocus = focusNode?.takeIf { it.isNotBlank() }
        currentScope = if (targetFocus != null) {
          if (targetFocus !in knownNodes) {
            knownNodes.add(targetFocus)
          }
          Scope.Node(targetFocus)
        } else {
          Scope.Options
        }

        invalidateOptionsMenu()
        renderScopeChips()
        applyScope()
        draftVm.initialized = true
        syncToViewModel()
      }
    }.exceptionallyAccept { e ->
      runOnUiThread {
        if (isFinishing) return@runOnUiThread
        val msg = e.cause?.defaultMessage() ?: e.defaultMessage()
        MaterialAlertDialogBuilder(this)
          .setTitle(R.string.config_save_failed)
          .setMessage(msg)
          .setPositiveButton(R.string.action_close) { _, _ -> finish() }
          .show()
      }
    }
  }

  private fun peerNodeNames(): List<String> =
    knownNodes.filter { it != ownNode }

  private fun renderScopeChips() {
    val group = binding.configScopeChips
    group.removeAllViews()

    fun addScopeChip(label: String, scope: Scope, selected: Boolean) {
      val chip = Chip(this).apply {
        text = label
        isCheckable = true
        isChecked = selected
        setOnClickListener {
          if (currentScope != scope) {
            currentScope = scope
            syncToViewModel()
            applyScope()
            renderScopeChips()
          }
        }
      }
      group.addView(chip)
      if (selected) {
        chip.post {
          binding.configScopeScroll.smoothScrollTo((chip.left - 48).coerceAtLeast(0), 0)
        }
      }
    }

    addScopeChip(
      getString(R.string.config_scope_options),
      Scope.Options,
      currentScope == Scope.Options,
    )

    for (node in knownNodes) {
      val isOwn = node == ownNode
      val label = if (isOwn) {
        getString(R.string.config_scope_own_format, node)
      } else {
        getString(R.string.config_scope_node_format, node)
      }
      val scope = Scope.Node(node)
      addScopeChip(label, scope, currentScope == scope)
    }

    addScopeChip(
      getString(R.string.config_scope_all),
      Scope.All,
      currentScope == Scope.All,
    )

    addScopeChip(
      getString(R.string.config_scope_raw),
      Scope.RawYaml,
      currentScope == Scope.RawYaml,
    )

    // Action chip: + Add node
    val addNodeChip = Chip(this).apply {
      text = getString(R.string.config_scope_add_node)
      isCheckable = false
      setOnClickListener { showAddNodeDialog() }
    }
    group.addView(addNodeChip)
  }

  private fun applyScope() {
    invalidateOptionsMenu()
    when (val s = currentScope) {
      Scope.Options -> {
        supportActionBar?.title = getString(R.string.config_section_options)
        binding.configList.isVisible = true
        binding.configRawContainer.isVisible = false
        binding.configAdd.isVisible = true
      }
      is Scope.Node -> {
        val isOwn = s.name == ownNode
        supportActionBar?.title = getString(
          if (isOwn) R.string.config_section_own_node else R.string.config_section_node,
          s.name
        )
        binding.configList.isVisible = true
        binding.configRawContainer.isVisible = false
        binding.configAdd.isVisible = true
      }
      Scope.All -> {
        supportActionBar?.title = getString(R.string.config_editor_title)
        binding.configList.isVisible = true
        binding.configRawContainer.isVisible = false
        binding.configAdd.isVisible = true
      }
      Scope.RawYaml -> {
        supportActionBar?.title = getString(R.string.config_scope_raw)
        binding.configList.isVisible = false
        binding.configRawContainer.isVisible = true
        binding.configAdd.isVisible = false
        binding.configQuickBar.isVisible = false
        return
      }
    }

    rebuildVisibleRows()
    renderQuickAddBar()
  }

  private fun rebuildVisibleRows() {
    visibleRows.clear()
    when (val s = currentScope) {
      Scope.Options -> {
        visibleRows.addAll(allRows.filter { it.kind == Row.Kind.OPTION })
      }
      is Scope.Node -> {
        visibleRows.addAll(allRows.filter { it.kind == Row.Kind.HOST && it.node == s.name })
      }
      Scope.All -> {
        visibleRows.add(
          Row(
            kind = Row.Kind.HEADER,
            sectionTitle = R.string.config_section_options,
            sectionSort = 0,
            net = stanza,
            node = null,
            k = "",
            original = "",
            header = true,
            headerText = getString(R.string.config_section_options),
          )
        )
        visibleRows.addAll(allRows.filter { it.kind == Row.Kind.OPTION })
        for (node in knownNodes) {
          val isOwn = node == ownNode
          visibleRows.add(
            Row(
              kind = Row.Kind.HEADER,
              sectionTitle = R.string.config_section_hosts,
              sectionSort = 1,
              net = stanza,
              node = node,
              k = "",
              original = "",
              header = true,
              headerText = getString(
                if (isOwn) R.string.config_section_own_node else R.string.config_section_node,
                node
              ),
            )
          )
          visibleRows.addAll(allRows.filter { it.kind == Row.Kind.HOST && it.node == node })
        }
      }
      Scope.RawYaml -> {}
    }
    adapter.notifyDataSetChanged()
  }

  private fun renderQuickAddBar() {
    val quickGroup = binding.configQuickChips
    quickGroup.removeAllViews()

    val (targetNode, specs, existingKeys) = when (val s = currentScope) {
      Scope.Options -> Triple(
        null,
        OPTION_SPECS,
        allRows.filter { it.kind == Row.Kind.OPTION }.map { it.key().lowercase() }.toSet()
      )
      is Scope.Node -> Triple(
        s.name,
        HOST_SPECS,
        allRows.filter { it.kind == Row.Kind.HOST && it.node == s.name }.map { it.key().lowercase() }.toSet()
      )
      else -> {
        binding.configQuickBar.isVisible = false
        return
      }
    }

    val missing = specs.filter { it.name.lowercase() !in existingKeys }
    if (missing.isEmpty()) {
      binding.configQuickBar.isVisible = false
      return
    }

    binding.configQuickBar.isVisible = true
    for (spec in missing) {
      val chip = Chip(this).apply {
        text = "+ ${spec.name}"
        isCheckable = false
        setOnClickListener {
          addKeyDialog(
            preselectedNode = targetNode,
            prefillKey = spec.name,
            prefillValue = spec.defaultSuggestion,
          )
        }
      }
      quickGroup.addView(chip)
    }
  }

  private fun showAddNodeDialog() {
    val pad = (20 * resources.displayMetrics.density).toInt()
    val container = LinearLayout(this).apply {
      orientation = LinearLayout.VERTICAL
      setPadding(pad, pad / 2, pad, 0)
    }

    val nameLayout = TextInputLayout(this).apply {
      hint = getString(R.string.config_add_node_name_hint)
    }
    val nameInput = TextInputEditText(nameLayout.context).apply {
      inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
      isSingleLine = true
    }
    nameLayout.addView(nameInput)

    val addrLayout = TextInputLayout(this).apply {
      hint = getString(R.string.config_add_node_address_hint)
      val lp = LinearLayout.LayoutParams(
        LinearLayout.LayoutParams.MATCH_PARENT,
        LinearLayout.LayoutParams.WRAP_CONTENT
      )
      lp.topMargin = pad / 2
      layoutParams = lp
    }
    val addrInput = TextInputEditText(addrLayout.context).apply {
      inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
      isSingleLine = true
    }
    addrLayout.addView(addrInput)

    container.addView(nameLayout)
    container.addView(addrLayout)

    val dialog = MaterialAlertDialogBuilder(this)
      .setTitle(R.string.config_add_node_title)
      .setView(container)
      .setPositiveButton(R.string.action_add, null)
      .setNegativeButton(R.string.action_cancel, null)
      .create()

    dialog.setOnShowListener {
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
        val rawName = nameInput.text?.toString()?.trim().orEmpty()
        if (!rawName.matches(NODE_NAME_RE)) {
          nameLayout.error = getString(R.string.config_add_node_bad_name)
          return@setOnClickListener
        }
        if (knownNodes.any { it.equals(rawName, ignoreCase = true) }) {
          nameLayout.error = getString(R.string.config_add_node_exists)
          return@setOnClickListener
        }
        deletedNodes.remove(rawName)
        knownNodes.add(rawName)
        val addr = addrInput.text?.toString()?.trim().orEmpty()
        if (addr.isNotEmpty()) {
          allRows.add(
            Row(
              kind = Row.Kind.HOST,
              sectionTitle = R.string.config_section_hosts,
              sectionSort = 1,
              net = stanza,
              node = rawName,
              k = "Address",
              original = "",
              newlyAdded = true,
            ).apply { set(addr) }
          )
        }
        allRows.add(
          Row(
            kind = Row.Kind.HOST,
            sectionTitle = R.string.config_section_hosts,
            sectionSort = 1,
            net = stanza,
            node = rawName,
            k = "Port",
            original = "",
            newlyAdded = true,
          ).apply { set("655") }
        )
        markDirty()
        currentScope = Scope.Node(rawName)
        renderScopeChips()
        applyScope()
        dialog.dismiss()
      }
    }
    dialog.show()
  }

  private fun confirmDeleteNode(nodeName: String) {
    if (nodeName == ownNode) return
    MaterialAlertDialogBuilder(this)
      .setTitle(getString(R.string.config_delete_node_title, nodeName))
      .setMessage(getString(R.string.config_delete_node_msg, nodeName))
      .setNegativeButton(R.string.action_cancel, null)
      .setPositiveButton(R.string.action_remove) { _, _ ->
        knownNodes.remove(nodeName)
        allRows.removeAll { it.kind == Row.Kind.HOST && it.node == nodeName }
        removedRows.removeAll { it.kind == Row.Kind.HOST && it.node == nodeName }
        if (nodeName in initialNodes) {
          deletedNodes.add(nodeName)
        }
        markDirty()
        currentScope = Scope.Options
        renderScopeChips()
        applyScope()
      }
      .show()
  }

  /**
   * Open the Add Parameter dialog:
   *  - Lists `Network Options` AND every node in `knownNodes`
   *  - Pre-selects the active node or `preselectedNode`
   *  - Provides clickable parameter preset chips and value preset chips
   *  - Validates without closing the dialog on error
   */
  private fun addKeyDialog(
    preselectedNode: String? = null,
    prefillKey: String? = null,
    prefillValue: String? = null,
  ) {
    // Targets: null = Network Options, non-null = Node name
    val targets: List<String?> = listOf(null) + knownNodes
    val targetLabels: Array<String> = targets.map { node ->
      if (node == null) {
        getString(R.string.config_section_options)
      } else if (node == ownNode) {
        getString(R.string.config_section_own_node, node)
      } else {
        getString(R.string.config_section_node, node)
      }
    }.toTypedArray()

    var selectedTargetIdx = if (preselectedNode != null) {
      targets.indexOf(preselectedNode).takeIf { it >= 0 } ?: 0
    } else {
      0
    }

    val dialogView = layoutInflater.inflate(R.layout.dialog_add_key, null)
    val addBinding = DialogAddKeyBinding.bind(dialogView)

    fun currentTargetNode(): String? = targets.getOrNull(selectedTargetIdx)

    fun updateValueSuggestionsForKey(keyName: String) {
      val targetNode = currentTargetNode()
      val spec = findKeySpec(isOption = targetNode == null, key = keyName)
      if (spec != null && spec.description.isNotEmpty()) {
        addBinding.addKeyDesc.text = spec.description
        addBinding.addKeyDesc.isVisible = true
      } else {
        addBinding.addKeyDesc.isVisible = false
      }

      val presets = spec?.valuePresets?.invoke(peerNodeNames()).orEmpty()
      addBinding.addKeyValueChips.removeAllViews()
      if (presets.isEmpty()) {
        addBinding.addKeyValueChipsScroll.isVisible = false
      } else {
        addBinding.addKeyValueChipsScroll.isVisible = true
        for (presetVal in presets) {
          val chip = Chip(this).apply {
            text = presetVal
            isCheckable = false
            setOnClickListener {
              addBinding.addKeyValue.setText(presetVal)
              addBinding.addKeyValue.setSelection(presetVal.length)
              addBinding.addKeyValueLayout.error = null
            }
          }
          addBinding.addKeyValueChips.addView(chip)
        }
      }
    }

    fun refreshPresetKeyChips() {
      val targetNode = currentTargetNode()
      val specs = if (targetNode == null) OPTION_SPECS else HOST_SPECS
      val existingKeys = allRows
        .filter { if (targetNode == null) it.kind == Row.Kind.OPTION else (it.kind == Row.Kind.HOST && it.node == targetNode) }
        .map { it.key().lowercase() }
        .toSet()

      addBinding.addKeyPresets.removeAllViews()
      // Show missing keys first, then existing ones
      val orderedSpecs = specs.filter { it.name.lowercase() !in existingKeys } +
        specs.filter { it.name.lowercase() in existingKeys }

      for (spec in orderedSpecs) {
        val chip = Chip(this).apply {
          text = spec.name
          isCheckable = false
          setOnClickListener {
            addBinding.addKeyName.setText(spec.name)
            addBinding.addKeyName.setSelection(spec.name.length)
            addBinding.addKeyNameLayout.error = null
            val existingRow = allRows.firstOrNull {
              it.key().equals(spec.name, ignoreCase = true) &&
                if (targetNode == null) it.kind == Row.Kind.OPTION else (it.kind == Row.Kind.HOST && it.node == targetNode)
            }
            val suggested = existingRow?.value()?.takeIf { it.isNotEmpty() } ?: spec.defaultSuggestion
            if (addBinding.addKeyValue.text.isNullOrBlank() && suggested.isNotEmpty()) {
              addBinding.addKeyValue.setText(suggested)
              addBinding.addKeyValue.setSelection(suggested.length)
            }
            updateValueSuggestionsForKey(spec.name)
          }
        }
        addBinding.addKeyPresets.addView(chip)
      }
    }

    // Opened from a node tab or a quick-add chip: the target is already
    // decided, so the section picker (another dialog on tap) is not shown.
    addBinding.addKeySectionLayout.isVisible = preselectedNode == null
    addBinding.addKeySection.setText(targetLabels[selectedTargetIdx])
    addBinding.addKeySection.setOnClickListener {
      MaterialAlertDialogBuilder(this)
        .setTitle(R.string.config_pick_section)
        .setItems(targetLabels) { _, which ->
          selectedTargetIdx = which
          addBinding.addKeySection.setText(targetLabels[which])
          refreshPresetKeyChips()
          updateValueSuggestionsForKey(addBinding.addKeyName.text?.toString()?.trim().orEmpty())
        }
        .show()
    }

    addBinding.addKeyName.addTextChangedListener(SimpleWatcher { s ->
      addBinding.addKeyNameLayout.error = null
      updateValueSuggestionsForKey(s?.toString()?.trim().orEmpty())
    })
    addBinding.addKeyValue.addTextChangedListener(SimpleWatcher {
      addBinding.addKeyValueLayout.error = null
    })

    refreshPresetKeyChips()

    if (!prefillKey.isNullOrBlank()) {
      addBinding.addKeyName.setText(prefillKey)
      addBinding.addKeyName.setSelection(prefillKey.length)
      updateValueSuggestionsForKey(prefillKey)
    }
    if (!prefillValue.isNullOrBlank()) {
      addBinding.addKeyValue.setText(prefillValue)
      addBinding.addKeyValue.setSelection(prefillValue.length)
    }

    val dialog = MaterialAlertDialogBuilder(this)
      .setTitle(R.string.config_add_key)
      .setView(dialogView)
      .setPositiveButton(R.string.action_add, null)
      .setNegativeButton(R.string.action_cancel, null)
      .create()

    dialog.setOnShowListener {
      dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener {
        val k = addBinding.addKeyName.text?.toString()?.trim().orEmpty()
        val v = addBinding.addKeyValue.text?.toString()?.trim().orEmpty()
        if (!k.matches(KEY_NAME_RE)) {
          addBinding.addKeyNameLayout.error = getString(R.string.config_bad_key)
          return@setOnClickListener
        }
        val targetNode = currentTargetNode()
        val isOption = targetNode == null
        val existing = allRows.firstOrNull {
          !it.header && it.key().equals(k, ignoreCase = true) &&
            if (isOption) it.kind == Row.Kind.OPTION else (it.kind == Row.Kind.HOST && it.node == targetNode)
        }
        if (existing != null) {
          if (v.isEmpty()) {
            addBinding.addKeyNameLayout.error = getString(R.string.config_key_exists)
            return@setOnClickListener
          }
          existing.set(v)
          markDirty()
          if (currentScope != Scope.All) {
            currentScope = if (isOption) Scope.Options else Scope.Node(targetNode!!)
            renderScopeChips()
          }
          applyScope()
          val visIdx = visibleRows.indexOf(existing)
          if (visIdx >= 0) binding.configList.scrollToPosition(visIdx)
          dialog.dismiss()
          return@setOnClickListener
        }

        val newRow = if (isOption) {
          Row(
            kind = Row.Kind.OPTION,
            sectionTitle = R.string.config_section_options,
            sectionSort = 0,
            net = stanza,
            node = null,
            k = k,
            original = "",
            newlyAdded = true,
          ).apply { set(v) }
        } else {
          Row(
            kind = Row.Kind.HOST,
            sectionTitle = R.string.config_section_hosts,
            sectionSort = 1,
            net = stanza,
            node = targetNode,
            k = k,
            original = "",
            newlyAdded = true,
          ).apply { set(v) }
        }

        allRows.add(newRow)
        markDirty()
        if (currentScope != Scope.All) {
          currentScope = if (isOption) Scope.Options else Scope.Node(targetNode!!)
          renderScopeChips()
        }
        applyScope()
        val visIdx = visibleRows.indexOf(newRow)
        if (visIdx >= 0) binding.configList.scrollToPosition(visIdx)
        dialog.dismiss()
      }
    }
    dialog.show()
  }

  private fun markDirty() {
    dirty.set(true)
    binding.configSave.isEnabled = true
    syncToViewModel()
  }

  private fun save() {
    if (!saving.compareAndSet(false, true)) return
    binding.configSave.isEnabled = false

    // Raw edits apply no matter which scope is on screen now: switching
    // tabs after typing YAML used to silently drop every raw change.
    val rawTextToWrite = rawPendingText
    val baseRawSnap = rawOriginalText
    val rawChanged = rawTextToWrite != null && rawTextToWrite != rawOriginalText
    val stanzaSnap = stanza
    val deletedNodesSnap = deletedNodes.toList()
    val structuredChange = deletedNodesSnap.isNotEmpty() ||
      removedRows.isNotEmpty() ||
      allRows.any { it.changed() }

    val removedOptionKeys = removedRows.filter { it.kind == Row.Kind.OPTION }.map { it.key() }
    val changedOptions = allRows.filter { it.kind == Row.Kind.OPTION && it.changed() }.map { r ->
      r.key() to splitOptionValues(r.key(), r.value())
    }
    val hostMutations = knownNodes.mapNotNull { node ->
      val hostChanges = LinkedHashMap<String, List<String>?>()
      for (r in removedRows.filter { it.kind == Row.Kind.HOST && it.node == node }) {
        hostChanges[r.key()] = null
        if (isPreferredTransportKey(r.key())) {
          hostChanges["PreferredTransports"] = null
          hostChanges["PreferredTransport"] = null
        }
      }
      for (r in allRows.filter { it.kind == Row.Kind.HOST && it.node == node }) {
        if (!r.changed()) continue
        if (isPreferredTransportKey(r.key())) {
          val vals = splitHostValues(r.key(), r.value())
          if (vals == null) {
            hostChanges["PreferredTransports"] = null
            hostChanges["PreferredTransport"] = null
          } else {
            hostChanges[r.key()] = vals
          }
        } else {
          hostChanges[r.key()] = splitHostValues(r.key(), r.value())
        }
      }
      val isNewNode = node !in initialNodes
      if (hostChanges.isNotEmpty() || isNewNode) node to hostChanges else null
    }

    Executor.supplyAsyncTask {
      if (rawChanged && rawTextToWrite != null) {
        yaml.writeRawText(rawTextToWrite, baseRawText = baseRawSnap)
      }
      if (!rawChanged || structuredChange) {
        yaml.editBatch {
          for (delNode in deletedNodesSnap) {
            removeHost(stanzaSnap, delNode)
          }

          val optChanges = LinkedHashMap<String, List<String>?>()
          if (deletedNodesSnap.isNotEmpty()) {
            val blocked = optionValues(stanzaSnap, "BlockedNodes")
              .flatMap { it.split(Regex("[\\s,;]+")) }
              .map { it.trim() }
              .filter { it.isNotEmpty() }
              .toMutableList()
            for (delNode in deletedNodesSnap) {
              if (delNode !in blocked) blocked.add(delNode)
            }
            optChanges["BlockedNodes"] = blocked
            val ct = optionValues(stanzaSnap, "ConnectTo")
              .flatMap { it.split(Regex("[\\s,;]+")) }
              .map { it.trim() }
              .filter { it.isNotEmpty() && it !in deletedNodesSnap }
            optChanges["ConnectTo"] = ct.ifEmpty { null }
            val fb = optionValues(stanzaSnap, "FallbackConnectTo")
              .flatMap { it.split(Regex("[\\s,;]+")) }
              .map { it.trim() }
              .filter { it.isNotEmpty() && it !in deletedNodesSnap }
            optChanges["FallbackConnectTo"] = fb.ifEmpty { null }
          }
          for (k in removedOptionKeys) {
            optChanges[k] = null
          }
          for ((k, vals) in changedOptions) {
            optChanges[k] = vals
          }
          if (optChanges.isNotEmpty()) {
            setOptions(stanzaSnap, optChanges)
          }

          for ((node, hostChanges) in hostMutations) {
            setHostMultiVars(stanzaSnap, node, hostChanges, createIfMissing = true)
          }
        }
      }
    }.thenAccept {
      runOnUiThread {
        saving.set(false)
        dirty.set(false)
        reconnectIfActive()
        notifyDone()
        setResult(RESULT_OK)
        finish()
      }
    }.exceptionallyAccept { e ->
      runOnUiThread {
        saving.set(false)
        binding.configSave.isEnabled = dirty.get()
        if (isFinishing) return@runOnUiThread
        val msg = e.cause?.defaultMessage() ?: e.defaultMessage()
        if (rawChanged) {
          binding.configRawLayout.error = msg
        }
        MaterialAlertDialogBuilder(this)
          .setTitle(R.string.config_save_failed)
          .setMessage(msg)
          .setPositiveButton(R.string.action_close, null)
          .show()
      }
    }
  }

  private fun notifyDone() {
    Snackbar.make(binding.configRoot, R.string.config_saved, Snackbar.LENGTH_SHORT).show()
  }

  private fun reconnectIfActive() {
    if (TincVpnService.isConnected() && TincVpnService.getCurrentNetName() == netName) {
      TincVpnService.connect(netName)
    }
  }

  private inner class Adapter : RecyclerView.Adapter<Holder>() {
    override fun getItemCount() = visibleRows.size

    override fun getItemViewType(position: Int) =
      if (visibleRows[position].header) VIEW_TYPE_HEADER else VIEW_TYPE_KEY

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): Holder =
      Holder(ConfigKeyItemBinding.inflate(LayoutInflater.from(parent.context), parent, false))

    override fun onBindViewHolder(holder: Holder, position: Int) {
      val r = visibleRows[position]
      val b = holder.binding
      holder.watcher?.let { b.keyValue.removeTextChangedListener(it) }
      holder.watcher = null

      if (r.header) {
        b.keySection.isVisible = true
        b.keySection.text = r.headerText
        b.keyRowContainer.isVisible = false
        return
      }

      b.keySection.isVisible = false
      b.keyRowContainer.isVisible = true
      b.keyName.text = r.key()

      val spec = findKeySpec(isOption = r.kind == Row.Kind.OPTION, key = r.key())
      if (spec != null && spec.description.isNotEmpty()) {
        b.keyDesc.text = spec.description
        b.keyDesc.isVisible = true
      } else {
        b.keyDesc.isVisible = false
      }

      b.keyValue.setText(r.value())

      val presets = spec?.valuePresets?.invoke(peerNodeNames()).orEmpty()
      b.keyValueChips.removeAllViews()
      if (presets.isEmpty()) {
        b.keyValueChipsScroll.isVisible = false
      } else {
        b.keyValueChipsScroll.isVisible = true
        populateRowValueChips(b.keyValueChips, b.keyValue, r, presets)
      }

      val w = SimpleWatcher { s ->
        r.set(s?.toString()?.trim().orEmpty())
        markDirty()
      }
      holder.watcher = w
      b.keyValue.addTextChangedListener(w)

      b.keyRemove.setOnClickListener {
        MaterialAlertDialogBuilder(this@ConfigEditorActivity)
          .setTitle(getString(R.string.config_remove_key_title, r.key()))
          .setMessage(R.string.config_remove_key_msg)
          .setPositiveButton(R.string.action_remove) { _, _ ->
            allRows.remove(r)
            r.set("")
            if (r.original.isNotEmpty()) removedRows.add(r)
            markDirty()
            rebuildVisibleRows()
            renderQuickAddBar()
          }
          .setNegativeButton(R.string.action_cancel, null)
          .show()
      }
    }

    private fun populateRowValueChips(
      chipGroup: ChipGroup,
      editText: TextInputEditText,
      row: Row,
      presets: List<String>,
    ) {
      val multiValueKey = isTokenListKey(row.key())

      for (preset in presets) {
        val chip = Chip(this@ConfigEditorActivity).apply {
          text = preset
          isCheckable = false
          setOnClickListener {
            val nextVal = if (isPreferredTransportKey(row.key()) && preset.equals("auto", ignoreCase = true)) {
              "auto"
            } else if (multiValueKey && !preset.contains(',')) {
              val currentItems = editText.text?.toString()
                ?.split(Regex("[\\s,;]+"))
                ?.map { it.trim() }
                ?.filter { it.isNotEmpty() && !(isPreferredTransportKey(row.key()) && it.equals("auto", ignoreCase = true)) }
                .orEmpty()
              val updated = if (currentItems.any { it.equals(preset, ignoreCase = true) }) {
                currentItems.filterNot { it.equals(preset, ignoreCase = true) }
              } else {
                currentItems + preset
              }
              updated.joinToString(", ")
            } else {
              preset
            }
            editText.setText(nextVal)
            editText.setSelection(nextVal.length)
            row.set(nextVal)
            markDirty()
          }
        }
        chipGroup.addView(chip)
      }
    }
  }

  private class Holder(
    val binding: ConfigKeyItemBinding,
    var watcher: TextWatcher? = null,
  ) : RecyclerView.ViewHolder(binding.root)

  private class SimpleWatcher(private val onChange: (Editable?) -> Unit) : TextWatcher {
    override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
    override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
    override fun afterTextChanged(s: Editable?) = onChange(s)
  }

  companion object {
    private const val EXTRA_NET_NAME = "netName"
    private const val EXTRA_FOCUS_NODE = "focusNode"
    private const val VIEW_TYPE_HEADER = 0
    private const val VIEW_TYPE_KEY = 1
    private const val MENU_DELETE_NODE = 100
    private const val MAX_BUNDLE_TEXT_CHARS = 128 * 1024
    private const val STATE_HAS_DRAFT = "has_draft"
    private const val STATE_STANZA = "stanza"
    private const val STATE_OWN_NODE = "own_node"
    private const val STATE_DIRTY = "dirty"
    private const val STATE_KNOWN_NODES = "known_nodes"
    private const val STATE_INITIAL_NODES = "initial_nodes"
    private const val STATE_DELETED_NODES = "deleted_nodes"
    private const val STATE_SCOPE_KIND = "scope_kind"
    private const val STATE_SCOPE_NODE = "scope_node"
    private const val STATE_ALL_ROWS = "all_rows"
    private const val STATE_REMOVED_ROWS = "removed_rows"
    private const val STATE_RAW_ORIGINAL = "raw_original"
    private const val STATE_RAW_PENDING = "raw_pending"

    private val KEY_NAME_RE = Regex("^[A-Za-z][A-Za-z0-9_]*$")
    private val NODE_NAME_RE = Regex("^[A-Za-z0-9][A-Za-z0-9_]*$")

    private val BOOL_PRESETS: (List<String>) -> List<String> = { listOf("yes", "no") }

    val HOST_SPECS: List<KeySpec> = listOf(
      KeySpec(
        name = "Address",
        description = "Public IP or hostname of this node (optional port after space)",
        defaultSuggestion = "",
      ),
      KeySpec(
        name = "Port",
        description = "Standard tinc TCP/UDP meta port (1–65535)",
        defaultSuggestion = "655",
        valuePresets = { listOf("655", "443", "8443") },
      ),
      KeySpec(
        name = "HttpsPort",
        description = "HTTPS stealth transport TCP port (0 = disabled)",
        defaultSuggestion = "8443",
        valuePresets = { listOf("443", "8443", "0") },
      ),
      KeySpec(
        name = "QuicPort",
        description = "QUIC (HTTP/3) stealth transport UDP port (0 = disabled)",
        defaultSuggestion = "8443",
        valuePresets = { listOf("443", "8443", "0") },
      ),
      KeySpec(
        name = "ObfsPort",
        description = "Obfuscated UDP transport port (0 = disabled)",
        defaultSuggestion = "19505",
        valuePresets = { listOf("19505", "8444", "0") },
      ),
      KeySpec(
        name = "PreferredTransports",
        description = "Preferred transport when dialing this node",
        defaultSuggestion = "quic",
        valuePresets = { listOf("auto", "quic", "https", "obfs", "sf", "sftcp", "plain") },
      ),
      KeySpec(
        name = "Subnet",
        description = "VPN IP/CIDR owned by this node (comma-separated if multiple)",
        defaultSuggestion = "",
      ),
      KeySpec(
        name = "Ed25519PublicKey",
        description = "Node's Ed25519 public key (base64)",
        defaultSuggestion = "",
      ),
      KeySpec(
        name = "DirectConnect",
        description = "Allow direct connections (TCP/UDP) to this node (no = force relay only)",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "IndirectData",
        description = "Relay data packets through hub instead of direct UDP",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "DirectOnly",
        description = "Only send data directly, never via intermediate relay",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "ClampMSS",
        description = "Clamp TCP MSS to tunnel MTU",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "Weight",
        description = "Routing metric weight for this node",
        defaultSuggestion = "10",
      ),
      KeySpec(
        name = "PeerTier",
        description = "Admission priority tier for TierGate hubs (1=default, 2+=primary relay)",
        defaultSuggestion = "1",
        valuePresets = { listOf("1", "2", "3") },
      ),
    )

    val OPTION_SPECS: List<KeySpec> = listOf(
      KeySpec(
        name = "ConnectTo",
        description = "Peer nodes to dial on startup (tap a peer chip to toggle)",
        defaultSuggestion = "",
        valuePresets = { peers -> peers },
      ),
      KeySpec(
        name = "FallbackConnectTo",
        description = "Ordered emergency fallback peers when primary ConnectTo is unreachable (tap a peer chip to toggle)",
        defaultSuggestion = "",
        valuePresets = { peers -> peers },
      ),
      KeySpec(
        name = "TierGate",
        description = "Reject lower-tier direct peers while any higher-tier peer is healthy",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "TierHoldBase",
        description = "Base probation hold window in seconds for flapping higher-tier peers (5–600)",
        defaultSuggestion = "45",
        valuePresets = { listOf("15", "30", "45", "60") },
      ),
      KeySpec(
        name = "NoDirectNodes",
        description = "Peers to never connect to directly — force traffic via relay nodes (tap a peer chip to toggle)",
        defaultSuggestion = "",
        valuePresets = { peers -> peers },
      ),
      KeySpec(
        name = "PreferredTransports",
        description = "Global transport dial priority (comma-separated)",
        defaultSuggestion = "quic, https, obfs, sf, sftcp, plain",
        valuePresets = { listOf("quic", "https", "obfs", "sf", "sftcp", "plain") },
      ),
      KeySpec(
        name = "SingleFlow",
        description = "Single-flow mode: udp (sf), tcp (sftcp), both, or no",
        defaultSuggestion = "no",
        valuePresets = { listOf("no", "udp", "tcp", "both") },
      ),
      KeySpec(
        name = "MultipathMode",
        description = "Application-level multipath & multi-WAN scheduler mode",
        defaultSuggestion = "failover",
        valuePresets = { listOf("off", "failover", "flowhash", "redundant", "split") },
      ),
      KeySpec(
        name = "MultipathConnections",
        description = "Number of parallel connections per peer for multipath (1–8)",
        defaultSuggestion = "2",
        valuePresets = { listOf("1", "2", "3", "4", "8") },
      ),
      KeySpec(
        name = "MultipathInterface",
        description = "Explicit uplink binding: iface[:ip[:weight[:backup[:mark]]]] (automatic on Android)",
        defaultSuggestion = "wlan0::100:0",
        valuePresets = { listOf("wlan0::100:0", "rmnet_data0::50:1") },
      ),
      KeySpec(
        name = "Transports",
        description = "Enabled transports on this device (comma-separated)",
        defaultSuggestion = "plain, sf, obfs, https, quic",
        valuePresets = { listOf("plain", "sf", "obfs", "https", "quic") },
      ),
      KeySpec(
        name = "Port",
        description = "Local tinc listen port",
        defaultSuggestion = "655",
        valuePresets = { listOf("655", "0") },
      ),
      KeySpec(
        name = "HttpsPort",
        description = "Local HTTPS listener port (0 = disabled)",
        defaultSuggestion = "0",
        valuePresets = { listOf("0", "443", "8443") },
      ),
      KeySpec(
        name = "HttpsProxyProtocol",
        description = "Expect HAProxy PROXY protocol v1/v2 on HttpsPort behind a local reverse proxy",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "QuicPort",
        description = "Local QUIC listener port (0 = disabled)",
        defaultSuggestion = "0",
        valuePresets = { listOf("0", "443", "8443") },
      ),
      KeySpec(
        name = "ObfsPort",
        description = "Local Obfuscated UDP listener port (0 = disabled)",
        defaultSuggestion = "0",
        valuePresets = { listOf("0", "19505") },
      ),
      KeySpec(
        name = "Mode",
        description = "Routing mode of the VPN mesh",
        defaultSuggestion = "router",
        valuePresets = { listOf("router", "switch", "hub") },
      ),
      KeySpec(
        name = "AutoConnect",
        description = "Automatically maintain mesh connections",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "LowPowerMode",
        description = "Battery saver leaf mode: fewer background mesh links/keepalives, +1000 routing weight (no transit relaying)",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "PingInterval",
        description = "Heartbeat ping interval in seconds",
        defaultSuggestion = "10",
        valuePresets = { listOf("5", "10", "15", "30") },
      ),
      KeySpec(
        name = "PingTimeout",
        description = "Heartbeat timeout in seconds before dead peer detection",
        defaultSuggestion = "5",
        valuePresets = { listOf("3", "5", "10") },
      ),
      KeySpec(
        name = "MaxTimeout",
        description = "Maximum reconnect backoff delay in seconds",
        defaultSuggestion = "30",
        valuePresets = { listOf("15", "30", "60") },
      ),
      KeySpec(
        name = "UdpDiscovery",
        description = "Probe direct UDP paths between peers",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "UdpDiscoveryInterval",
        description = "Direct UDP probe interval in seconds",
        defaultSuggestion = "2",
        valuePresets = { listOf("1", "2", "5") },
      ),
      KeySpec(
        name = "UdpDiscoveryTimeout",
        description = "Direct UDP probe timeout in seconds",
        defaultSuggestion = "6",
        valuePresets = { listOf("4", "6", "10") },
      ),
      KeySpec(
        name = "DirectOnly",
        description = "Disable relay forwarding, require direct peer links",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "IndirectData",
        description = "Force all data through relay hubs (disable direct UDP)",
        defaultSuggestion = "no",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "LocalDiscovery",
        description = "Discover peers on the same LAN",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "UDPRebindOnWake",
        description = "Rebind UDP sockets when phone wakes or changes network",
        defaultSuggestion = "yes",
        valuePresets = BOOL_PRESETS,
      ),
      KeySpec(
        name = "InterfaceRoute",
        description = "Subnets routed through the VPN (e.g. 0.0.0.0/0 for full tunnel)",
        defaultSuggestion = "0.0.0.0/0",
        valuePresets = { listOf("0.0.0.0/0", "10.0.0.0/8", "192.168.0.0/16") },
      ),
      KeySpec(
        name = "DNSServer",
        description = "DNS server(s) pushed to the VPN interface",
        defaultSuggestion = "1.1.1.1",
        valuePresets = { listOf("1.1.1.1", "8.8.8.8", "9.9.9.9") },
      ),
      KeySpec(
        name = "MTU",
        description = "VPN interface MTU",
        defaultSuggestion = "1380",
        valuePresets = { listOf("1280", "1380", "1400", "1420") },
      ),
      KeySpec(
        name = "AddressFamily",
        description = "Address family used for sockets",
        defaultSuggestion = "any",
        valuePresets = { listOf("any", "ipv4", "ipv6") },
      ),
    )

    private val TOKEN_LIST_KEYS = setOf(
      "connectto",
      "nodirectnodes",
      "blockednodes",
      "transports",
      "preferredtransports",
      "preferredtransport",
    )

    private val COMMA_LIST_OPTION_KEYS = setOf(
      "subnet",
      "address",
      "interfaceroute",
      "interfaceaddress",
      "dnsserver",
      "searchdomain",
      "allowapplication",
      "disallowapplication",
      "allowfamily",
      "multipathinterface",
    )

    private val COMMA_LIST_HOST_KEYS = setOf(
      "subnet",
      "address",
    )

    fun isPreferredTransportKey(key: String): Boolean =
      key.equals("PreferredTransports", ignoreCase = true) ||
        key.equals("PreferredTransport", ignoreCase = true)

    fun isTokenListKey(key: String): Boolean =
      key.trim().lowercase() in TOKEN_LIST_KEYS

    internal fun splitOptionValues(key: String, rawValue: String): List<String>? {
      val trimmed = rawValue.trim()
      if (trimmed.isEmpty()) return null
      if (isPreferredTransportKey(key) && trimmed.equals("auto", ignoreCase = true)) return null
      val lower = key.trim().lowercase()
      return when {
        lower in TOKEN_LIST_KEYS ->
          trimmed.split(Regex("[\\s,;]+"))
            .map(String::trim)
            .filter { it.isNotEmpty() && !(isPreferredTransportKey(key) && it.equals("auto", ignoreCase = true)) }
            .ifEmpty { null }
        lower in COMMA_LIST_OPTION_KEYS ->
          trimmed.split(',')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .ifEmpty { null }
        else -> listOf(trimmed)
      }
    }

    internal fun splitHostValues(key: String, rawValue: String): List<String>? {
      val trimmed = rawValue.trim()
      if (trimmed.isEmpty()) return null
      if (isPreferredTransportKey(key) && trimmed.equals("auto", ignoreCase = true)) return null
      val lower = key.trim().lowercase()
      return when {
        lower in TOKEN_LIST_KEYS ->
          trimmed.split(Regex("[\\s,;]+"))
            .map(String::trim)
            .filter { it.isNotEmpty() && !(isPreferredTransportKey(key) && it.equals("auto", ignoreCase = true)) }
            .ifEmpty { null }
        lower in COMMA_LIST_HOST_KEYS ->
          trimmed.split(',')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .ifEmpty { null }
        else -> listOf(trimmed)
      }
    }

    fun findKeySpec(isOption: Boolean, key: String): KeySpec? {
      val list = if (isOption) OPTION_SPECS else HOST_SPECS
      return list.firstOrNull { it.name.equals(key, ignoreCase = true) }
    }

    fun intent(context: Context, netName: String): Intent =
      Intent(context, ConfigEditorActivity::class.java).putExtra(EXTRA_NET_NAME, netName)

    /** From a peer row: opens the editor directly in that node's dedicated tab. */
    fun intent(context: Context, netName: String, focusNode: String): Intent =
      Intent(context, ConfigEditorActivity::class.java)
        .putExtra(EXTRA_NET_NAME, netName)
        .putExtra(EXTRA_FOCUS_NODE, focusNode)
  }
}
