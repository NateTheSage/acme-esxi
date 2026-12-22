// Adds a Copy button to each command block. The page works without it.
if (navigator.clipboard) {
  for (const block of document.querySelectorAll('pre')) {
    const button = document.createElement('button')
    button.type = 'button'
    button.textContent = 'Copy'
    button.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(block.textContent)
        button.textContent = 'Copied'
      } catch {
        button.textContent = "Couldn't copy"
      }
      setTimeout(() => { button.textContent = 'Copy' }, 2000)
    })
    block.after(button)
  }
}
