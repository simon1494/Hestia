let theme;try{theme=localStorage.getItem('hestia-theme')}catch{}document.documentElement.dataset.theme=theme||(matchMedia('(prefers-color-scheme:dark)').matches?'dark':'light');
