document.addEventListener('click',function(event){var nav=event.target.closest('[data-sentryiq-nav]');if(nav){var target=nav.getAttribute('data-sentryiq-nav');if(target)window.location.assign(target);}});
document.addEventListener('submit',function(event){var form=event.target.closest('form[data-confirm-submit]');if(form&&!window.confirm(form.getAttribute('data-confirm-submit')||'Are you sure?'))event.preventDefault();});
document.addEventListener('DOMContentLoaded',function(){
var t=document.querySelector('.vault-mobile-menu-toggle'),m=document.getElementById('vault-mobile-menu');
if(t&&m)t.addEventListener('click',function(){var o=m.classList.toggle('mobile-open');t.setAttribute('aria-expanded',o?'true':'false');});
var i=document.getElementById('docs-input'),n=document.getElementById('docs-file-name'),w=document.getElementById('docs-upload-warning');
if(!i)return;
var form=i.closest('form'),button=form?form.querySelector('button[type="submit"]'):null;
function issue(files){
if(files.length>10)return 'Choose no more than 10 documents per upload.';
var total=0;
for(var x=0;x<files.length;x++){if(files[x].size<=0)return 'Empty files cannot be uploaded.';if(files[x].size>104857600)return 'Each document must be 100 MiB or smaller.';total+=files[x].size;}
if(total>209715200)return 'The combined upload size must be 200 MiB or smaller.';
return '';
}
function update(){
var files=Array.from(i.files||[]),problem=issue(files);
if(n)n.textContent=files.length?files.length+' document'+(files.length===1?'':'s')+' selected':'No documents selected';
if(w){w.textContent=problem;w.hidden=!problem;}
if(button)button.disabled=!!problem;
}
i.addEventListener('change',update);
if(form)form.addEventListener('submit',function(event){if(issue(Array.from(i.files||[]))){event.preventDefault();update();}});
update();
});
